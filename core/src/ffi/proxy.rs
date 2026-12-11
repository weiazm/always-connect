//! Proxy-only sessions, proxy links, and managed Hysteria2 clients.

use super::{c_list, c_str, owned};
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
/// {"level":"ok|warn|fail","text":…,"millis":…,"site":…} for
/// ac_string_free; null on bad input.
#[no_mangle]
pub extern "C" fn ac_proxy_probe(server: *const c_char, rules: *const c_char) -> *mut c_char {
    let Some(line) = c_str(server) else { return std::ptr::null_mut() };
    let rules: Vec<String> = c_str(rules).unwrap_or_default().lines().map(str::to_owned).collect();
    let site = crate::split_proxy::site_from_rules(&rules);
    let result = match crate::split_proxy::Server::parse(&line) {
        Some(server) => crate::split_proxy::probe(&server, site.as_deref()),
        None => crate::split_proxy::Probe { level: crate::split_proxy::Level::Fail, text: "代理地址无效".into(), millis: 0 },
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
    let job = handle.0.lock().unwrap().network_check_job();
    Box::into_raw(Box::new(ProxyCheckJob(Box::new(job))))
}

/// Consumes the job; call exactly once, on the background queue.
#[no_mangle]
pub extern "C" fn ac_proxy_only_network_check_run(job: *mut ProxyCheckJob) -> *mut c_char {
    if job.is_null() { return std::ptr::null_mut(); }
    let job = unsafe { Box::from_raw(job) };
    owned(serde_json::to_string(&(job.0)()).unwrap_or_else(|_| "[]".into()))
}

/// The proxy-only session behind an opaque handle.
pub struct ProxyOnlyHandle(std::sync::Mutex<crate::proxy_only::ProxyOnly>);

pub struct ProxyConnectionsJob {
    routing: std::sync::Arc<crate::split_proxy::Routing>,
    gateways: Vec<String>,
}

#[no_mangle]
pub extern "C" fn ac_proxy_only_connections_job(
    handle: *const ProxyOnlyHandle,
    gateways: *const c_char,
) -> *mut ProxyConnectionsJob {
    let routing = unsafe { handle.as_ref() }.and_then(|handle| handle.0.lock().unwrap().routing());
    routing.map_or(std::ptr::null_mut(), |routing| Box::into_raw(Box::new(ProxyConnectionsJob {
        routing,
        gateways: c_list(gateways, ','),
    })))
}

#[no_mangle]
pub extern "C" fn ac_proxy_only_connections_run(job: *mut ProxyConnectionsJob) -> *mut c_char {
    if job.is_null() { return owned("[]".into()); }
    let ProxyConnectionsJob { routing, gateways } = *unsafe { Box::from_raw(job) };
    let context = crate::connections::Context {
        gateway_ips: gateways,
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
    struct Wire { interface: Option<String>, gateway: Option<String>, dns: Vec<String> }
    let wire: Wire = json.and_then(|text| serde_json::from_str(&text).ok()).unwrap_or_default();
    crate::proxy_only::Network { interface: wire.interface, gateway: wire.gateway, dns: wire.dns }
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
        Ok(session) => Box::into_raw(Box::new(ProxyOnlyHandle(std::sync::Mutex::new(session)))),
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
    handle.0.lock().unwrap().update_rules(rule_lines(c_str(rules)));
}

#[no_mangle]
pub extern "C" fn ac_proxy_only_update_egress(handle: *mut ProxyOnlyHandle, json: *const c_char) {
    let Some(handle) = (unsafe { handle.as_ref() }) else { return };
    let cfg = c_str(json).and_then(|s| serde_json::from_str::<crate::egress_control::EgressConfig>(&s).ok());
    handle.0.lock().unwrap().update_egress(cfg);
}

#[no_mangle]
pub extern "C" fn ac_proxy_only_update_network(handle: *mut ProxyOnlyHandle, network: *const c_char) {
    let Some(handle) = (unsafe { handle.as_ref() }) else { return };
    handle.0.lock().unwrap().update_network(proxy_network(c_str(network)));
}

/// The panel's split status for this session (same keys as the engine's).
#[no_mangle]
pub extern "C" fn ac_proxy_only_status(handle: *mut ProxyOnlyHandle) -> *mut c_char {
    let Some(handle) = (unsafe { handle.as_ref() }) else { return owned("{}".into()) };
    owned(handle.0.lock().unwrap().status_json())
}

#[no_mangle]
pub extern "C" fn ac_proxy_only_egress_status(handle: *mut ProxyOnlyHandle) -> *mut c_char {
    let Some(handle) = (unsafe { handle.as_ref() }) else { return owned("{}".into()) };
    owned(handle.0.lock().unwrap().egress_status())
}

#[no_mangle]
pub extern "C" fn ac_proxy_only_recheck_egress(handle: *mut ProxyOnlyHandle, group: u32) -> bool {
    let Some(handle) = (unsafe { handle.as_ref() }) else { return false };
    let job = handle.0.lock().unwrap().recheck_egress_job(group);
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
        let countries = handle.0.lock().unwrap().allow_egress_country(&cfg, group, started, &c_str(country)?, &observed)?;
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
    let routing = handle.0.lock().unwrap().routing();
    let Some(routing) = routing else { return -1 };
    let Some(server) = routing.table().server(proxy_index).cloned() else { return -1 };
    let target = crate::split_proxy::ResolvedTarget {
        via: crate::split_proxy::RouteVia::Proxy { index: proxy_index, server, health_key: None },
        target: crate::split_proxy::Target::Name(host),
        resolved_ips: Vec::new(),
        pin: None,
    };
    match routing.check_egress(&target) {
        Ok(_) => 1,
        Err(_) => 0,
    }
}

/// Stops the session (DNS entry first) and frees the handle.

#[no_mangle]
pub extern "C" fn ac_proxy_only_stop_handover(handle: *mut ProxyOnlyHandle, handover: u32) {
    // 32-bit at the Swift boundary (DESIGN.md §79.5).
    let handover = handover != 0;
    if handle.is_null() { return; }
    let handle = unsafe { Box::from_raw(handle) };
    handle.0.lock().unwrap().stop_with_handover(handover);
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

// MARK: - Hysteria2 managed proxy (§七十)

/// The bundled Hysteria2 client's path and the platform shell's signature
/// check (this service's leaf certificate), run before a client first runs
/// and again whenever the file changes. `test_mode`: harnesses only.
#[no_mangle]
pub extern "C" fn ac_hysteria_set_binary(path: *const c_char,
                                         verifier: Option<crate::split_proxy::hysteria::Verifier>,
                                         test_mode: u32) {
    // 32-bit at the Swift boundary (DESIGN.md §79.5).
    let test_mode = test_mode != 0;
    if let Some(p) = c_str(path) {
        crate::split_proxy::hysteria::configure_binary(std::path::PathBuf::from(p), verifier, test_mode);
    }
}

/// Immediately stops all managed Hysteria2 client processes.
#[no_mangle]
pub extern "C" fn ac_hysteria_stop_all() {
    crate::split_proxy::redirect::release_handover();
    crate::split_proxy::hysteria::shared().stop_all();
}

/// Removes stale per-run Hysteria2 config directories left by a crashed service.
#[no_mangle]
pub extern "C" fn ac_hysteria_clean_runtime() {
    crate::split_proxy::hysteria::clean_runtime_dir();
}

/// Probes one Hysteria2 candidate proxy in the background service (§七十):
/// `server` is `"hysteria2 <host> <ports> auth=... ..."`, `rules` one per line.
/// Returns `{"level":"ok|warn|fail","text":…,"millis":…,"site":…}` for `ac_string_free`.
#[no_mangle]
pub extern "C" fn ac_hysteria_probe(server: *const c_char, rules: *const c_char) -> *mut c_char {
    let Some(line) = c_str(server) else { return std::ptr::null_mut() };
    let rules: Vec<String> = c_str(rules).unwrap_or_default().lines().map(str::to_owned).collect();
    let site = crate::split_proxy::site_from_rules(&rules);
    let result = if let Some(key) = line.strip_prefix("saved-hysteria2 ") {
        crate::split_proxy::hysteria::probe_saved(key, site.as_deref())
    } else if let Some(spec) = crate::split_proxy::HysteriaSpec::parse_rule_line(&line) {
        crate::split_proxy::hysteria::probe_hysteria(&spec, site.as_deref(), None)
    } else {
        crate::split_proxy::Probe {
            level: crate::split_proxy::Level::Fail,
            text: "代理地址无效".into(),
            millis: 0,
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
pub extern "C" fn ac_proxy_only_should_run(wanted: u32, engine_active: u32, cisco_active: u32) -> bool {
    // 32-bit at the Swift boundary (DESIGN.md §79.5).
    let wanted = wanted != 0;
    let engine_active = engine_active != 0;
    let cisco_active = cisco_active != 0;
    crate::proxy_only::should_run(wanted, engine_active, cisco_active)
}

/// A crashed service's DNS entry, removed at the next start.
#[no_mangle]
pub extern "C" fn ac_proxy_only_remove_leftover() {
    crate::proxy_only::remove_leftover();
}

/// Capture a picker probe on the session queue. Running it consumes the job.
#[no_mangle]
pub extern "C" fn ac_dns_candidate_job(engine: *const crate::oc_engine::Engine,
    standalone: *const ProxyOnlyHandle, request: *const c_char) -> *mut crate::dns_forwarder::candidate::CandidateJob {
    use crate::dns_forwarder::candidate::CandidateJob;
    let job = (|| {
        let request = serde_json::from_str(&c_str(request).filter(|s| s.len() <= 2048)?).ok()?;
        let source = if let Some(engine) = unsafe { engine.as_ref() } {
            engine.candidate_dns_source()?
        } else {
            unsafe { standalone.as_ref() }?.0.lock().unwrap().candidate_dns_source()
        };
        CandidateJob::prepare(source, !engine.is_null(), request)
    })();
    job.map_or(std::ptr::null_mut(), |job| Box::into_raw(Box::new(job)))
}

#[no_mangle]
pub extern "C" fn ac_dns_candidate_run(job: *mut crate::dns_forwarder::candidate::CandidateJob) -> *mut c_char {
    if job.is_null() { return std::ptr::null_mut(); }
    owned(unsafe { Box::from_raw(job) }.run())
}
