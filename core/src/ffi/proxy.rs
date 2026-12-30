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
#[path = "proxy_tests.rs"]
mod tests;
