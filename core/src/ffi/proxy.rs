//! Proxy-only sessions, proxy links, and managed Hysteria2 clients.

use super::{c_str, owned};
use std::ffi::{c_char, c_void, CString};

#[no_mangle]
pub extern "C" fn ac_egress_config_valid(json: *const c_char) -> bool {
    c_str(json).filter(|s| s.len() <= 524_288)
        .and_then(|s| serde_json::from_str::<crate::egress_control::EgressConfig>(&s).ok())
        .is_some_and(|cfg| cfg.valid())
}

/// Checks one proxy now (§69.8): `server` as in the split list
/// ("socks5|http <host> <port> [<user> <password>]", percent-encoded),
/// `rules` the proxy's rules one per line (the first plain name is asked
/// of the proxy). Blocks up to ~20 s: call off the main thread. Returns
/// {"level":"ok|warn|fail","text":…,"millis":…,"site":…} (millis is
/// null unless the site responded) for
/// ac_string_free; null on bad input.
#[no_mangle]
pub extern "C" fn ac_proxy_probe(server: *const c_char, rules: *const c_char) -> *mut c_char {
    let Some(line) = c_str(server) else { return std::ptr::null_mut() };
    let rules: Vec<String> = c_str(rules).unwrap_or_default().lines().map(str::to_owned).collect();
    let (site, dns) = crate::split_proxy::site_and_dns(&rules);
    let result = match crate::split_proxy::Server::parse(&line) {
        Some(server) => crate::split_proxy::probe(&server, site.as_deref(), dns.as_ref()),
        None => crate::split_proxy::Probe { level: crate::split_proxy::Level::Fail, text: "代理地址无效".into(), millis: None },
    };
    let json = serde_json::json!({"level": result.level.word(), "text": result.text, "millis": result.millis, "site": site});
    CString::new(json.to_string()).map(CString::into_raw).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "C" fn ac_list_rule_valid(rule: *const c_char) -> bool {
    c_str(rule).is_some_and(|rule| crate::egress_control::valid_rule(&rule, false))
}

#[no_mangle]
pub extern "C" fn ac_egress_match_targets(config: *const c_char, targets: *const c_char) -> *mut c_char {
    #[derive(serde::Deserialize)]
    struct Target {
        host: Option<String>,
        address: String,
    }
    let match_all = || {
        let cfg: crate::egress_control::EgressConfig = serde_json::from_str(&c_str(config)?).ok()?;
        let targets: Vec<Target> = serde_json::from_str(&c_str(targets)?).ok()?;
        let sites = cfg.protected_sites();
        let matched: Vec<_> = targets.into_iter().map(|target| {
            sites.group_for_addresses(target.host.as_deref().unwrap_or(""), target.address.parse().ok().into_iter())
        }).collect();
        serde_json::to_string(&matched).ok()
    };
    match_all().map(owned).unwrap_or(std::ptr::null_mut())
}

pub struct ProxyCheckJob(Box<dyn FnOnce() -> Vec<crate::network_check::Item> + Send>);

/// Take a snapshot on the session queue. The job owns everything required to
/// run after the proxy-only handle has been stopped or released.
#[no_mangle]
pub extern "C" fn ac_proxy_only_network_check_job(handle: *const ProxyOnlyHandle) -> *mut ProxyCheckJob {
    let Some(handle) = (unsafe { handle.as_ref() }) else { return std::ptr::null_mut(); };
    let job = handle.shared.0.lock().unwrap().session.network_check_job();
    Box::into_raw(Box::new(ProxyCheckJob(Box::new(job))))
}

/// Consumes the job; call exactly once, on the background queue.
#[no_mangle]
pub extern "C" fn ac_proxy_only_network_check_run(job: *mut ProxyCheckJob) -> *mut c_char {
    if job.is_null() { return std::ptr::null_mut(); }
    let job = unsafe { Box::from_raw(job) };
    owned(serde_json::to_string(&(job.0)()).unwrap_or_else(|_| "[]".into()))
}

struct ProxyOnlyShared {
    session: crate::proxy_only::ProxyOnly,
    generation: u64,
    retry_deadline: Option<std::time::Instant>,
    retry_worker_active: bool,
    in_flight_job: bool,
    stopped: bool,
    handover: bool,
    retry_thread: Option<std::thread::JoinHandle<()>>,
}

/// The proxy-only session behind an opaque handle. `StatusView` serves status
/// and egress reads without taking the session mutex (§141). The session and
/// deferred IP-refresh scheduling share one `OrderedMutex` (`LockRank::ProxyOnlyEngine`)
/// + `OrderedCondvar` so scheduling never races with worker exit and stop
/// cancels any pending wait immediately.
pub struct ProxyOnlyHandle {
    shared: std::sync::Arc<(
        crate::lock_order::OrderedMutex<ProxyOnlyShared>,
        crate::lock_order::OrderedCondvar,
    )>,
    view: crate::proxy_only::StatusView,
}

impl ProxyOnlyHandle {
    pub(super) fn candidate_dns_source(&self) -> std::sync::Arc<crate::dns_forwarder::Inner> {
        self.view.candidate_dns_source()
    }
}

pub struct ProxyConnectionsJob {
    routing: std::sync::Arc<crate::split_proxy::Routing>,
}

#[no_mangle]
pub extern "C" fn ac_proxy_only_connections_job(handle: *const ProxyOnlyHandle) -> *mut ProxyConnectionsJob {
    let routing = unsafe { handle.as_ref() }.and_then(|handle| handle.view.routing());
    routing.map_or(std::ptr::null_mut(), |routing| Box::into_raw(Box::new(ProxyConnectionsJob { routing })))
}

#[no_mangle]
pub extern "C" fn ac_proxy_only_connections_run(job: *mut ProxyConnectionsJob) -> *mut c_char {
    if job.is_null() { return owned("[]".into()); }
    let ProxyConnectionsJob { routing } = *unsafe { Box::from_raw(job) };
    let context = crate::connections::Context {
        gateway_ips: Vec::new(),
        direct_addresses: Vec::new(),
        direct_networks: Vec::new(),
        names: None,
        proxy: Some(&routing),
    };
    owned(crate::connections::to_json(&crate::connections::list(&context)))
}

static PROXY_ONLY_EGRESS_PROBE: std::sync::OnceLock<std::sync::Mutex<Option<crate::egress_control::ProbeHook>>> =
    std::sync::OnceLock::new();

fn proxy_only_probe_slot() -> &'static std::sync::Mutex<Option<crate::egress_control::ProbeHook>> {
    PROXY_ONLY_EGRESS_PROBE.get_or_init(|| std::sync::Mutex::new(None))
}

/// Registers the platform's TLS probe hook for proxy-only exit protection (§71).
#[no_mangle]
pub extern "C" fn ac_proxy_only_set_egress_probe_with_peer(
    ctx: *mut c_void,
    cb: Option<extern "C" fn(*mut c_void, *const c_char, *mut usize, *mut u8, usize) -> *mut u8>,
) {
    let Some(cb) = cb else {
        *proxy_only_probe_slot().lock().unwrap() = None;
        return;
    };
    let ctx = ctx as usize;
    *proxy_only_probe_slot().lock().unwrap() = Some(std::sync::Arc::new(move |req, actual_peer| {
        let json = serde_json::to_string(req).ok()?;
        let c = CString::new(json).ok()?;
        let mut len = 0usize;
        let mut peer_buf = [0u8; 64];
        let ptr = cb(ctx as *mut c_void, c.as_ptr(), &mut len, peer_buf.as_mut_ptr(), peer_buf.len());
        if let Some(end) = peer_buf.iter().position(|b| *b == 0) {
            if let Ok(text) = std::str::from_utf8(&peer_buf[..end]) {
                *actual_peer = text.parse().ok();
            }
        }
        if ptr.is_null() { return None; }
        let out = unsafe { std::slice::from_raw_parts(ptr, len) }.to_vec();
        unsafe { libc::free(ptr.cast()) };
        Some(out)
    }));
}

fn proxy_network(json: Option<String>) -> crate::proxy_only::Network {
    #[derive(serde::Deserialize, Default)]
    #[serde(rename_all = "camelCase")]
    struct Wire {
        interface: Option<String>,
        gateway: Option<String>,
        dns: Vec<String>,
        default_interface: Option<String>,
        local_ip: Option<String>,
    }
    let wire: Wire = json.and_then(|text| serde_json::from_str(&text).ok()).unwrap_or_default();
    let default_interface = wire.default_interface.or_else(crate::connections::default_route_interface);
    let router_ip = wire.gateway.as_deref().and_then(|g| g.parse::<std::net::Ipv4Addr>().ok());
    let local_ip = wire.local_ip.or_else(|| {
        wire.interface
            .as_deref()
            .and_then(|iface| crate::route_owner::local_addr::interface_ipv4_for_router(iface, router_ip))
            .map(|ip| ip.to_string())
    });
    crate::proxy_only::Network {
        interface: wire.interface,
        gateway: wire.gateway,
        dns: wire.dns,
        default_interface,
        local_ip,
    }
}

fn rule_lines(text: Option<String>) -> Vec<String> {
    text.unwrap_or_default().lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_owned).collect()
}

/// Starts the proxy-only session: `rules` the split list text with the
/// proxies in it, `network` {"interface":"en0","dns":["192.0.2.1"]}.
/// Null on failure, with the reason in `*error` (free with ac_string_free).
#[no_mangle]
pub extern "C" fn ac_proxy_only_start_with_egress(
    rules: *const c_char,
    network: *const c_char,
    egress: *const c_char,
    support: *const c_char,
    boot: *const c_char,
    no_routes: u32,
    error: *mut *mut c_char,
) -> *mut ProxyOnlyHandle {
    // 32-bit at the Swift boundary (DESIGN.md §79.5).
    let no_routes = no_routes != 0;
    let support = c_str(support).unwrap_or_default();
    let egress_cfg = c_str(egress).and_then(|s| serde_json::from_str::<crate::egress_control::EgressConfig>(&s).ok());
    let hook = proxy_only_probe_slot().lock().unwrap().clone();
    let result = crate::proxy_only::ProxyOnly::start_with_egress(
        rule_lines(c_str(rules)),
        proxy_network(c_str(network)),
        std::path::Path::new(&support),
        c_str(boot).unwrap_or_default(),
        if no_routes { 0 } else { 53 },
        no_routes,
        egress_cfg,
        hook,
    );
    match result {
        Ok(session) => {
            let view = session.status_view();
            let shared = std::sync::Arc::new((
                crate::lock_order::OrderedMutex::new(
                    crate::lock_order::LockRank::ProxyOnlyEngine,
                    ProxyOnlyShared {
                        session,
                        generation: 0,
                        retry_deadline: None,
                        retry_worker_active: false,
                        in_flight_job: false,
                        stopped: false,
                        handover: false,
                        retry_thread: None,
                    },
                ),
                crate::lock_order::OrderedCondvar::new(),
            ));
            Box::into_raw(Box::new(ProxyOnlyHandle { shared, view }))
        }
        Err(reason) => {
            if !error.is_null() { unsafe { *error = owned(reason.to_owned()) }; }
            std::ptr::null_mut()
        }
    }
}

#[no_mangle]
pub extern "C" fn ac_proxy_only_startup_retry_ms(reason: *const c_char) -> u32 {
    c_str(reason).map_or(0, |message| crate::proxy_only::startup_retry_ms(&message))
}

#[no_mangle]
pub extern "C" fn ac_proxy_only_update_rules(handle: *mut ProxyOnlyHandle, rules: *const c_char) {
    let Some(handle) = (unsafe { handle.as_ref() }) else { return };
    let mut guard = handle.shared.0.lock().unwrap();
    guard.generation = guard.generation.wrapping_add(1);
    guard.session.update_rules(rule_lines(c_str(rules)));
}

#[no_mangle]
pub extern "C" fn ac_proxy_only_update_egress(handle: *mut ProxyOnlyHandle, json: *const c_char) {
    let Some(handle) = (unsafe { handle.as_ref() }) else { return };
    let cfg = c_str(json).and_then(|s| serde_json::from_str::<crate::egress_control::EgressConfig>(&s).ok());
    let mut guard = handle.shared.0.lock().unwrap();
    guard.generation = guard.generation.wrapping_add(1);
    guard.session.update_egress(cfg);
}

fn spawn_proxy_ip_retry_locked(
    shared: &std::sync::Arc<(
        crate::lock_order::OrderedMutex<ProxyOnlyShared>,
        crate::lock_order::OrderedCondvar,
    )>,
    guard: &mut ProxyOnlyShared,
    wait: std::time::Duration,
) -> Option<std::thread::JoinHandle<()>> {
    if guard.stopped {
        return None;
    }
    let deadline = std::time::Instant::now() + wait;
    guard.retry_deadline = Some(match guard.retry_deadline {
        Some(existing) => existing.min(deadline),
        None => deadline,
    });
    if guard.retry_worker_active {
        shared.1.notify_one();
        return None;
    }
    // Reap any previously finished worker handle before spawning a fresh one.
    let finished_prev = guard.retry_thread.take();
    guard.retry_worker_active = true;
    let worker_shared = std::sync::Arc::clone(shared);
    match std::thread::Builder::new()
        .name("ac-proxy-ip-retry".into())
        .spawn(move || {
            let mut state = worker_shared.0.lock().unwrap();
            loop {
                if state.stopped {
                    state.retry_deadline = None;
                    state.retry_worker_active = false;
                    return;
                }
                let Some(target) = state.retry_deadline else {
                    state.retry_worker_active = false;
                    return;
                };
                let now = std::time::Instant::now();
                if target > now {
                    let (next_state, _) = worker_shared
                        .1
                        .wait_timeout(state, target.saturating_duration_since(now))
                        .unwrap();
                    state = next_state;
                    continue;
                }
                state.retry_deadline = None;
                let generation = state.generation;
                match state.session.take_deferred_ip_refresh(generation, std::time::Instant::now()) {
                    crate::proxy_only::TakeDeferredRefresh::None => {
                        if state.retry_deadline.is_none() {
                            state.retry_worker_active = false;
                            return;
                        }
                    }
                    crate::proxy_only::TakeDeferredRefresh::Wait(wait_more) => {
                        let next_deadline = std::time::Instant::now() + wait_more;
                        state.retry_deadline = Some(match state.retry_deadline {
                            Some(existing) => existing.min(next_deadline),
                            None => next_deadline,
                        });
                    }
                    crate::proxy_only::TakeDeferredRefresh::Run(job) => {
                        state.in_flight_job = true;
                        drop(state);
                        let result = job.execute();
                        state = worker_shared.0.lock().unwrap();
                        state.in_flight_job = false;
                        if state.stopped || state.generation != result.generation {
                            let stopped = state.stopped;
                            let handover = state.handover;
                            let dns_registered = state.session.dns_registered();
                            drop(state);
                            result.rollback(stopped, handover, dns_registered);
                            state = worker_shared.0.lock().unwrap();
                            if state.stopped {
                                state.retry_deadline = None;
                                state.retry_worker_active = false;
                                return;
                            }
                            continue;
                        }
                        state.session.commit_deferred_ip_refresh(result);
                        if state.retry_deadline.is_none() {
                            state.retry_worker_active = false;
                            return;
                        }
                    }
                }
            }
        }) {
        Ok(join) => guard.retry_thread = Some(join),
        Err(_) => {
            guard.retry_worker_active = false;
            guard.retry_deadline = None;
        }
    }
    finished_prev
}

#[no_mangle]
pub extern "C" fn ac_proxy_only_update_network(handle: *mut ProxyOnlyHandle, network: *const c_char) {
    let Some(handle) = (unsafe { handle.as_ref() }) else { return };
    let net = proxy_network(c_str(network));
    let prev_thread = {
        let mut guard = handle.shared.0.lock().unwrap();
        guard.generation = guard.generation.wrapping_add(1);
        if let Some(wait) = guard.session.update_network_at(net, std::time::Instant::now()) {
            spawn_proxy_ip_retry_locked(&handle.shared, &mut guard, wait)
        } else {
            None
        }
    };
    if let Some(prev) = prev_thread {
        let _ = prev.join();
    }
}

#[no_mangle]
pub extern "C" fn ac_proxy_only_woke(handle: *mut ProxyOnlyHandle) {
    let Some(handle) = (unsafe { handle.as_ref() }) else { return };
    handle.shared.0.lock().unwrap().session.woke();
}

/// The panel's split status for this session (same keys as the engine's).
#[no_mangle]
pub extern "C" fn ac_proxy_only_status(handle: *mut ProxyOnlyHandle) -> *mut c_char {
    let Some(handle) = (unsafe { handle.as_ref() }) else { return owned("{}".into()) };
    owned(handle.view.status_json())
}

#[no_mangle]
pub extern "C" fn ac_proxy_only_egress_status(handle: *mut ProxyOnlyHandle) -> *mut c_char {
    let Some(handle) = (unsafe { handle.as_ref() }) else { return owned("{}".into()) };
    owned(handle.view.egress_status())
}

#[no_mangle]
pub extern "C" fn ac_proxy_only_recheck_egress(handle: *mut ProxyOnlyHandle, group: u32) -> bool {
    let Some(handle) = (unsafe { handle.as_ref() }) else { return false };
    let job = handle.shared.0.lock().unwrap().session.recheck_egress_job(group);
    job.is_some_and(|run| run())
}

#[no_mangle]
pub extern "C" fn ac_proxy_only_allow_egress_country(
    handle: *mut ProxyOnlyHandle,
    expected: *const c_char,
    group: u32,
    started: f64,
    country: *const c_char,
    evidence: *const c_char,
) -> *mut c_char {
    let result = (|| -> Option<String> {
        let handle = unsafe { handle.as_ref() }?;
        let cfg: crate::egress_control::EgressConfig = serde_json::from_str(&c_str(expected)?).ok()?;
        let observed: crate::egress_control::Observation = serde_json::from_str(&c_str(evidence)?).ok()?;
        let countries = handle.shared.0.lock().unwrap().session.allow_egress_country(&cfg, group, started, &c_str(country)?, &observed)?;
        serde_json::to_string(&countries).ok()
    })();
    result.map(owned).unwrap_or(std::ptr::null_mut())
}

/// Checks one proxied hostname against the proxy-only session's live relay
/// egress gate (for Swift+Rust bridge harnesses without root/pf).
/// Returns 1 on Allow (or unprotected), 0 on Block, -1 on invalid handle/args.
#[no_mangle]
pub extern "C" fn ac_proxy_only_check_egress_target(
    handle: *mut ProxyOnlyHandle,
    proxy_index: usize,
    host: *const c_char,
) -> i32 {
    let Some(handle) = (unsafe { handle.as_ref() }) else { return -1 };
    let Some(host) = c_str(host) else { return -1 };
    let routing = handle.shared.0.lock().unwrap().session.routing();
    let Some(routing) = routing else { return -1 };
    let Some(server) = routing.table().server(proxy_index).cloned() else { return -1 };
    let target = crate::split_proxy::ResolvedTarget {
        via: crate::split_proxy::RouteVia::Proxy { index: proxy_index, server, health_key: None, managed_spec: None },
        target: crate::split_proxy::Target::Name(host),
        resolved_ips: Vec::new(),
        pin: None,
        dns_policy: None,
        chain: vec![proxy_index],
    };
    match routing.check_egress(&target) {
        Ok(_) => 1,
        Err(_) => 0,
    }
}

/// Stops the session (DNS entry first), cancels any deferred IP-refresh worker
/// immediately, joins it, and frees the handle.

#[no_mangle]
pub extern "C" fn ac_proxy_only_stop_handover(handle: *mut ProxyOnlyHandle, handover: u32) {
    // 32-bit at the Swift boundary (DESIGN.md §79.5).
    let handover = handover != 0;
    if handle.is_null() { return; }
    let handle = unsafe { Box::from_raw(handle) };
    let worker = {
        let mut guard = handle.shared.0.lock().unwrap();
        guard.stopped = true;
        guard.handover = handover;
        guard.generation = guard.generation.wrapping_add(1);
        guard.retry_deadline = None;
        handle.shared.1.notify_all();
        guard.session.stop_with_handover(handover);
        // When the worker is idle/waiting on the condvar, join it immediately
        // (< 5 ms). When it is already executing a bounded external command
        // outside the lock, return immediately (< 1 s) and let the worker's
        // post-command generation/stopped check roll back its own writes.
        if guard.in_flight_job { None } else { guard.retry_thread.take() }
    };
    if let Some(join) = worker {
        let _ = join.join();
    }
}

/// Parses a proxy link for the editor and configuration import. The input
/// length excludes the terminator so embedded NULs reach the parser.
/// Returns JSON with either a `link` or an `error`. Free with `ac_string_free`.
#[no_mangle]
pub extern "C" fn ac_proxy_link_parse(bytes: *const c_char, count: usize) -> *mut c_char {
    if bytes.is_null() || count > isize::MAX as usize {
        return std::ptr::null_mut();
    }
    let bytes = unsafe { std::slice::from_raw_parts(bytes.cast::<u8>(), count) };
    let Ok(text) = std::str::from_utf8(bytes) else { return std::ptr::null_mut() };
    let json = match crate::split_proxy::link::parse(text) {
        Ok(link) => serde_json::json!({ "link": link }),
        Err(error) => serde_json::json!({ "error": error }),
    };
    CString::new(json.to_string()).map(CString::into_raw).unwrap_or(std::ptr::null_mut())
}

// MARK: - Managed split-proxy engine (sing-box, spec/sing-box-proxy.md)

/// Configures the bundled minimal proxy engine path and signature verifier
/// (same leaf certificate as the background service). `test_mode`: harnesses only.
#[no_mangle]
pub extern "C" fn ac_managed_proxy_set_binary(
    path: *const c_char,
    verifier: Option<crate::split_proxy::managed::Verifier>,
    test_mode: u32,
) {
    let test_mode = test_mode != 0;
    if let Some(p) = c_str(path) {
        crate::split_proxy::managed::configure_binary(std::path::PathBuf::from(p), verifier, test_mode);
    }
}

/// Immediately stops all managed proxy engine processes and releases handover state.
#[no_mangle]
pub extern "C" fn ac_managed_proxy_stop_all() {
    crate::split_proxy::redirect::release_handover();
    crate::split_proxy::managed::shared().stop_all();
}

/// Removes legacy per-run Hysteria2 config dirs left by older versions (spec §7).
#[no_mangle]
pub extern "C" fn ac_managed_proxy_clean_legacy() {
    crate::split_proxy::managed::clean_legacy_runtime_dir();
}

/// Probes one saved or candidate managed proxy inside the background service:
/// `server` is `"saved-managed <key>"` (or legacy `"saved-hysteria2 <key>"`) or
/// a candidate managed rule line (`trojan ...`, `hysteria2 ...`, `vless ...`, etc.).
#[no_mangle]
pub extern "C" fn ac_managed_proxy_probe(server: *const c_char, rules: *const c_char) -> *mut c_char {
    let Some(line) = c_str(server) else { return std::ptr::null_mut() };
    let rules: Vec<String> = c_str(rules).unwrap_or_default().lines().map(str::to_owned).collect();
    let (site, dns) = crate::split_proxy::site_and_dns(&rules);
    let result = if let Some(key) = line.strip_prefix("saved-managed ").or_else(|| line.strip_prefix("saved-hysteria2 ")) {
        crate::split_proxy::managed::probe_saved(key, site.as_deref(), dns.as_ref())
    } else if let Some(spec) = crate::split_proxy::ManagedSpec::parse_rule_line(&line) {
        crate::split_proxy::managed::probe_spec(&spec, site.as_deref(), dns.as_ref(), None)
    } else {
        crate::split_proxy::Probe {
            level: crate::split_proxy::Level::Fail,
            text: "代理地址无效".into(),
            millis: None,
        }
    };
    let json = serde_json::json!({
        "level": result.level.word(),
        "text": result.text,
        "millis": result.millis,
        "site": site,
    });
    CString::new(json.to_string()).map(CString::into_raw).unwrap_or(std::ptr::null_mut())
}

/// Whether it should run now (§69.20): the decision is the core's.
#[no_mangle]
pub extern "C" fn ac_proxy_only_should_run(wanted: u32, engine_active: u32) -> bool {
    // 32-bit at the Swift boundary (DESIGN.md §79.5).
    let wanted = wanted != 0;
    let engine_active = engine_active != 0;
    crate::proxy_only::should_run(wanted, engine_active)
}

/// A crashed service's DNS entry, removed at the next start.
#[no_mangle]
pub extern "C" fn ac_proxy_only_remove_leftover() {
    crate::proxy_only::remove_leftover();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;
    use std::time::{Duration, Instant};

    #[test]
    fn proxy_only_stop_cancels_throttled_retry_immediately_and_never_leaves_sleeping_thread() {
        let dir = tempfile::tempdir().unwrap();
        let rules = CString::new("proxy:0 socks5 203.0.113.20 1080\nvia:0:proxied.example\n").unwrap();
        let mk_net = |ip: &str| {
            CString::new(format!(
                r#"{{"interface":"en0","gateway":"192.168.127.1","dns":["192.0.2.53"],"defaultInterface":"en0","localIp":"{ip}"}}"#
            ))
            .unwrap()
        };
        let support = CString::new(dir.path().to_str().unwrap()).unwrap();
        let boot = CString::new("B1").unwrap();
        let mut err: *mut c_char = std::ptr::null_mut();
        let handle = ac_proxy_only_start_with_egress(
            rules.as_ptr(),
            mk_net("192.168.127.2").as_ptr(),
            std::ptr::null(),
            support.as_ptr(),
            boot.as_ptr(),
            1,
            &mut err,
        );
        assert!(!handle.is_null(), "proxy_only handle must start");

        // Trigger >4 same-network IP changes to schedule a ~60s deferred retry worker.
        for octet in 10..=16 {
            let net = mk_net(&format!("192.168.127.{octet}"));
            ac_proxy_only_update_network(handle, net.as_ptr());
        }
        let shared = unsafe { std::sync::Arc::clone(&(*handle).shared) };
        {
            let guard = shared.0.lock().unwrap();
            assert!(guard.retry_worker_active, "retry worker must be scheduled under ProxyOnlyEngine lock");
            assert!(guard.retry_deadline.is_some());
        }

        let started = Instant::now();
        ac_proxy_only_stop_handover(handle, 0);
        assert!(started.elapsed() < Duration::from_secs(2), "stop must wake and join retry worker immediately");
        {
            let guard = shared.0.lock().unwrap();
            assert!(!guard.retry_worker_active, "retry worker must have exited immediately on stop");
            assert!(guard.stopped);
        }
    }

    #[test]
    fn proxy_only_retry_worker_reschedules_in_lock_without_losing_last_refresh() {
        let dir = tempfile::tempdir().unwrap();
        let rules = CString::new("proxy:0 socks5 203.0.113.20 1080\nvia:0:proxied.example\n").unwrap();
        let mk_net = |ip: &str| {
            CString::new(format!(
                r#"{{"interface":"en0","gateway":"192.168.127.1","dns":["192.0.2.53"],"defaultInterface":"en0","localIp":"{ip}"}}"#
            ))
            .unwrap()
        };
        let support = CString::new(dir.path().to_str().unwrap()).unwrap();
        let boot = CString::new("B1").unwrap();
        let mut err: *mut c_char = std::ptr::null_mut();
        let handle = ac_proxy_only_start_with_egress(
            rules.as_ptr(),
            mk_net("192.168.127.2").as_ptr(),
            std::ptr::null(),
            support.as_ptr(),
            boot.as_ptr(),
            1,
            &mut err,
        );
        assert!(!handle.is_null());
        let shared = unsafe { std::sync::Arc::clone(&(*handle).shared) };
        {
            // Schedule a short retry via the same locked helper, then immediately
            // shorten/overwrite deadline while worker is active: must converge to inactive.
            let mut guard = shared.0.lock().unwrap();
            let _ = spawn_proxy_ip_retry_locked(&shared, &mut guard, Duration::from_millis(40));
            assert!(guard.retry_worker_active);
            let _ = spawn_proxy_ip_retry_locked(&shared, &mut guard, Duration::from_millis(10));
            assert!(guard.retry_worker_active);
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if !shared.0.lock().unwrap().retry_worker_active {
                break;
            }
            assert!(Instant::now() < deadline, "retry worker did not finish cleanly");
            std::thread::sleep(Duration::from_millis(10));
        }
        // Scheduling a subsequent refresh after clean exit must spawn a fresh worker cleanly.
        {
            let mut guard = shared.0.lock().unwrap();
            let prev = spawn_proxy_ip_retry_locked(&shared, &mut guard, Duration::from_millis(10));
            assert!(guard.retry_worker_active);
            drop(guard);
            if let Some(j) = prev { let _ = j.join(); }
        }
        ac_proxy_only_stop_handover(handle, 0);
        assert!(!shared.0.lock().unwrap().retry_worker_active);
    }

    #[test]
    fn proxy_only_stop_returns_within_1s_while_retry_command_blocks_2s_and_leaves_no_routes_or_dns() {
        use std::collections::BTreeSet;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{mpsc, Arc, Mutex};

        let dir = tempfile::tempdir().unwrap();
        let dns_live = Arc::new(AtomicBool::new(false));
        let dns_writer_flag = Arc::clone(&dns_live);
        let dns_writer: crate::proxy_only::DnsWriter = Arc::new(move |on| {
            dns_writer_flag.store(on, Ordering::SeqCst);
            true
        });
        let mk_net = |ip: &str| crate::proxy_only::Network {
            interface: Some("en0".into()),
            gateway: Some("192.168.127.1".into()),
            dns: vec!["192.0.2.53".into()],
            default_interface: Some("en0".into()),
            local_ip: Some(ip.into()),
        };
        let session = crate::proxy_only::ProxyOnly::start_for_ffi_test(
            vec!["proxy:0 socks5 203.0.113.20 1080".into(), "via:0:proxied.example".into()],
            mk_net("192.168.127.2"),
            dir.path(),
            "B1".into(),
            dns_writer,
        )
        .expect("proxy_only test session must start");
        assert!(dns_live.load(Ordering::SeqCst), "DNS entry must be active after start");

        // Install a tracked route and simulate a 2s stall on repoint (change/add)
        // while delete completes immediately and removes from `installed_routes`.
        let installed_routes = Arc::new(Mutex::new(BTreeSet::<String>::new()));
        let stall_repoint = Arc::new(AtomicBool::new(false));
        let current_ip = Arc::new(Mutex::new(std::net::Ipv4Addr::new(192, 168, 127, 2)));
        let (repoint_entered_tx, repoint_entered_rx) = mpsc::channel::<()>();
        let repoint_entered_tx = Arc::new(Mutex::new(Some(repoint_entered_tx)));
        {
            let routes_set = Arc::clone(&installed_routes);
            let stall = Arc::clone(&stall_repoint);
            let tx_slot = Arc::clone(&repoint_entered_tx);
            let ip_slot = Arc::clone(&current_ip);
            session.routes_for_test().test_local_ip_hook(Box::new(move |_| Some(*ip_slot.lock().unwrap())));
            session.routes_for_test().test_ifa_health_hook(Box::new(|_, _, _| {
                crate::route_owner::local_addr::RouteIfaHealth::Healthy
            }));
            let routes_set_table = Arc::clone(&installed_routes);
            session.routes_for_test().test_route_table(
                Box::new(move |args| {
                    let is_delete = args.contains(&"delete");
                    let target = args.iter().copied().find(|a| a.starts_with("203.0.113.")).map(str::to_owned);
                    if is_delete {
                        if let Some(t) = target {
                            routes_set.lock().unwrap().remove(&t);
                        }
                        return 0;
                    }
                    if stall.load(Ordering::SeqCst) {
                        if let Some(tx) = tx_slot.lock().unwrap().take() {
                            let _ = tx.send(());
                        }
                        std::thread::sleep(Duration::from_secs(2));
                    }
                    if let Some(t) = target {
                        routes_set.lock().unwrap().insert(t);
                    }
                    0
                }),
                Box::new(move || {
                    let mut text = String::from(
                        "Routing tables\n\nInternet:\nDestination        Gateway            Flags               Netif Expire\ndefault            192.168.127.1      UGScIg              en0\n",
                    );
                    for host in routes_set_table.lock().unwrap().iter() {
                        text.push_str(&format!("{host:<18} 192.168.127.1      UGHS                en0\n"));
                    }
                    crate::network_check::Output { ok: true, text }
                }),
            );
            assert!(session.routes_for_test().add_via(&["203.0.113.20".into()], "192.168.127.1", Some("en0")));
            assert!(installed_routes.lock().unwrap().contains("203.0.113.20"));
        }

        let view = session.status_view();
        let shared = Arc::new((
            crate::lock_order::OrderedMutex::new(
                crate::lock_order::LockRank::ProxyOnlyEngine,
                ProxyOnlyShared {
                    session,
                    generation: 0,
                    retry_deadline: None,
                    retry_worker_active: false,
                    in_flight_job: false,
                    stopped: false,
                    handover: false,
                    retry_thread: None,
                },
            ),
            crate::lock_order::OrderedCondvar::new(),
        ));
        let handle = Box::into_raw(Box::new(ProxyOnlyHandle {
            shared: Arc::clone(&shared),
            view,
        }));

        // Exhaust burst budget so the next same-network IP change is deferred.
        for octet in 10..=15 {
            let mut guard = shared.0.lock().unwrap();
            let _ = guard.session.update_network_at(mk_net(&format!("192.168.127.{octet}")), Instant::now());
        }
        // Switch kernel local IP so repoint_via sees drift, enable the 2s stall
        // on repoint, reset budget so the worker runs right away, and schedule
        // a short retry deadline (20ms).
        *current_ip.lock().unwrap() = std::net::Ipv4Addr::new(192, 168, 127, 15);
        stall_repoint.store(true, Ordering::SeqCst);
        {
            let mut guard = shared.0.lock().unwrap();
            guard.session.force_budget_ready_for_test();
            let _ = spawn_proxy_ip_retry_locked(&shared, &mut guard, Duration::from_millis(20));
        }

        // Wait until the worker is blocked inside the 2s external route command.
        repoint_entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("retry worker must enter the 2s blocking route command");

        // User disconnects while the external command is blocked for 2s:
        // stop MUST return within 1s (not block on ProxyOnlyEngine lock!).
        let stop_started = Instant::now();
        ac_proxy_only_stop_handover(handle, 0);
        let stop_elapsed = stop_started.elapsed();
        assert!(
            stop_elapsed < Duration::from_secs(1),
            "disconnect stalled {:?} waiting on 2s retry worker command",
            stop_elapsed
        );

        // Wait for the background worker to finish its 2s command and roll back.
        let rollback_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if !shared.0.lock().unwrap().retry_worker_active {
                break;
            }
            assert!(Instant::now() < rollback_deadline, "retry worker did not finish rollback");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            installed_routes.lock().unwrap().is_empty(),
            "rollback must leave zero routes behind, remaining={:?}",
            *installed_routes.lock().unwrap()
        );
        assert!(
            !dns_live.load(Ordering::SeqCst),
            "rollback must leave zero DNS entries behind"
        );
    }

    #[test]
    fn proxy_only_deferred_worker_rolls_back_slow_dns_write_on_stop_and_does_not_overwrite_newer_generation() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::{mpsc, Arc, Mutex};

        let dir = tempfile::tempdir().unwrap();
        let dns_live = Arc::new(AtomicBool::new(false));
        let stall_dns_on = Arc::new(AtomicBool::new(false));
        let (dns_entered_tx, dns_entered_rx) = mpsc::channel::<()>();
        let dns_entered_tx = Arc::new(Mutex::new(Some(dns_entered_tx)));
        let dns_flag = Arc::clone(&dns_live);
        let stall_flag = Arc::clone(&stall_dns_on);
        let dns_writer: crate::proxy_only::DnsWriter = Arc::new(move |on| {
            if on && stall_flag.load(Ordering::SeqCst) {
                if let Some(tx) = dns_entered_tx.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                std::thread::sleep(Duration::from_secs(2));
            }
            dns_flag.store(on, Ordering::SeqCst);
            true
        });
        let paused_net = crate::proxy_only::Network {
            interface: Some("en0".into()),
            gateway: Some("192.168.127.1".into()),
            dns: vec![], // Starts paused (NoIpv4Dns)
            default_interface: Some("en0".into()),
            local_ip: Some("192.168.127.2".into()),
        };
        let session = crate::proxy_only::ProxyOnly::start_for_ffi_test(
            vec!["proxy:0 socks5 203.0.113.20 1080".into(), "via:0:proxied.example".into()],
            paused_net.clone(),
            dir.path(),
            "B1".into(),
            dns_writer,
        )
        .expect("starts paused");
        assert!(!dns_live.load(Ordering::SeqCst));

        // 1. Slow dns_writer(true) (2s) interrupted by stop: stop returns < 1s
        //    and worker rolls back DNS to false once the slow scutil returns.
        let view = session.status_view();
        let shared = Arc::new((
            crate::lock_order::OrderedMutex::new(
                crate::lock_order::LockRank::ProxyOnlyEngine,
                ProxyOnlyShared {
                    session,
                    generation: 0,
                    retry_deadline: None,
                    retry_worker_active: false,
                    in_flight_job: false,
                    stopped: false,
                    handover: false,
                    retry_thread: None,
                },
            ),
            crate::lock_order::OrderedCondvar::new(),
        ));
        let handle = Box::into_raw(Box::new(ProxyOnlyHandle {
            shared: Arc::clone(&shared),
            view,
        }));
        stall_dns_on.store(true, Ordering::SeqCst);
        {
            let mut guard = shared.0.lock().unwrap();
            let resumed_net = crate::proxy_only::Network {
                dns: vec!["192.0.2.53".into()],
                local_ip: Some("192.168.127.9".into()),
                ..paused_net.clone()
            };
            guard.session.set_pending_ip_refresh_for_test(resumed_net);
            let _ = spawn_proxy_ip_retry_locked(&shared, &mut guard, Duration::from_millis(20));
        }
        dns_entered_rx.recv_timeout(Duration::from_secs(2)).expect("worker entered slow dns_writer(true)");
        let stop_started = Instant::now();
        ac_proxy_only_stop_handover(handle, 0);
        assert!(stop_started.elapsed() < Duration::from_secs(1), "stop stalled on slow dns_writer");
        let deadline = Instant::now() + Duration::from_secs(5);
        while shared.0.lock().unwrap().retry_worker_active {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(!dns_live.load(Ordering::SeqCst), "slow dns_writer(true) must be rolled back to false on stop");

        // 2. Generation supersede: a newer update_network arrives while worker is
        //    blocked in-flight -> stale job must NOT overwrite newer session state.
        let (entered2_tx, entered2_rx) = mpsc::channel::<()>();
        let entered2_tx = Arc::new(Mutex::new(Some(entered2_tx)));
        let (release2_tx, release2_rx) = mpsc::channel::<()>();
        let release2_rx = Arc::new(Mutex::new(release2_rx));
        let call_count = Arc::new(AtomicUsize::new(0));
        let cc = Arc::clone(&call_count);
        let dns_live2 = Arc::new(AtomicBool::new(false));
        let df2 = Arc::clone(&dns_live2);
        let dns_writer2: crate::proxy_only::DnsWriter = Arc::new(move |on| {
            if on && cc.fetch_add(1, Ordering::SeqCst) == 0 {
                if let Some(tx) = entered2_tx.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                let _ = release2_rx.lock().unwrap().recv_timeout(Duration::from_secs(3));
            }
            df2.store(on, Ordering::SeqCst);
            true
        });
        let session2 = crate::proxy_only::ProxyOnly::start_for_ffi_test(
            vec!["proxy:0 socks5 203.0.113.20 1080".into(), "via:0:proxied.example".into()],
            paused_net.clone(),
            dir.path(),
            "B1".into(),
            dns_writer2,
        )
        .expect("starts paused");
        let view2 = session2.status_view();
        let shared2 = Arc::new((
            crate::lock_order::OrderedMutex::new(
                crate::lock_order::LockRank::ProxyOnlyEngine,
                ProxyOnlyShared {
                    session: session2,
                    generation: 0,
                    retry_deadline: None,
                    retry_worker_active: false,
                    in_flight_job: false,
                    stopped: false,
                    handover: false,
                    retry_thread: None,
                },
            ),
            crate::lock_order::OrderedCondvar::new(),
        ));
        let handle2 = Box::into_raw(Box::new(ProxyOnlyHandle {
            shared: Arc::clone(&shared2),
            view: view2,
        }));
        {
            let mut guard = shared2.0.lock().unwrap();
            guard.session.set_pending_ip_refresh_for_test(crate::proxy_only::Network {
                dns: vec!["192.0.2.53".into()],
                local_ip: Some("192.168.127.11".into()),
                ..paused_net.clone()
            });
            let _ = spawn_proxy_ip_retry_locked(&shared2, &mut guard, Duration::from_millis(20));
        }
        entered2_rx.recv_timeout(Duration::from_secs(2)).expect("worker 2 entered slow dns_writer");
        // Newer network update bumps generation and keeps session paused with a different IP.
        let newer_json = CString::new(
            r#"{"interface":"en0","gateway":"192.168.127.1","dns":[],"defaultInterface":"en0","localIp":"192.168.127.99"}"#,
        )
        .unwrap();
        ac_proxy_only_update_network(handle2, newer_json.as_ptr());
        let _ = release2_tx.send(());
        let deadline2 = Instant::now() + Duration::from_secs(3);
        while shared2.0.lock().unwrap().retry_worker_active {
            assert!(Instant::now() < deadline2);
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(
            shared2.0.lock().unwrap().session.network_for_test().local_ip.as_deref(),
            Some("192.168.127.99"),
            "superseded worker must not overwrite newer session network"
        );
        assert!(
            !dns_live2.load(Ordering::SeqCst),
            "superseded worker must undo its stale dns_writer(true) when newer session is paused"
        );
        ac_proxy_only_stop_handover(handle2, 0);
    }
}
