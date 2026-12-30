//! OpenConnect connection lifecycle and session state.

use super::{c_list, c_str, cstring, owned, take_malloced, Ctx};
use crate::{network_guard, oc_engine};
use std::ffi::{c_char, c_void, CStr, CString};
use std::os::raw::c_int;

#[repr(C)]
pub struct AcEngineHooks {
    pub ctx: *mut c_void,
    pub state: extern "C" fn(*mut c_void, c_int, *const c_char),
    pub terminal: extern "C" fn(*mut c_void, c_int),
    pub network_available: extern "C" fn(*mut c_void) -> bool,
    /// "router|interface" (malloc'd) or null.
    pub physical_network: extern "C" fn(*mut c_void, *const c_char) -> *mut c_char,
    /// Comma-separated (malloc'd) or null.
    pub local_dns: extern "C" fn(*mut c_void, *const c_char) -> *mut c_char,
    /// A PEM path (malloc'd) or null.
    pub system_roots: extern "C" fn(*mut c_void) -> *mut c_char,
    pub verify_bundled_code: extern "C" fn(*const c_char) -> u32,
    pub stopped: extern "C" fn(*mut c_void),
    pub release: extern "C" fn(*mut c_void),
}

/// `config` is the engine Config JSON (the password inside is wiped from
/// this copy once parsed). Null on bad input or before ac_guard_init.
#[no_mangle]
pub extern "C" fn ac_oc_new(config: *const c_char, hooks: *const AcEngineHooks) -> *mut oc_engine::Engine {
    let (Some(json), Some(h), Some(guard)) = (c_str(config), unsafe { hooks.as_ref() }, network_guard::shared()) else {
        return std::ptr::null_mut();
    };
    let parsed = serde_json::from_str::<oc_engine::Config>(&json);
    let mut json = json;
    unsafe {
        for b in json.as_bytes_mut() {
            std::ptr::write_volatile(b, 0);
        }
    }
    let Ok(mut config) = parsed else { return std::ptr::null_mut() };
    if let Some(text) = config.direct_domains_text.take() {
        config.direct_domains = Some(text.lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_owned).collect());
    }
    let ctx = std::sync::Arc::new(Ctx(h.ctx, h.release));
    let c = || std::sync::Arc::clone(&ctx);
    let (state, terminal, physical_network, local_dns, system_roots, stopped) =
        (h.state, h.terminal, h.physical_network, h.local_dns, h.system_roots, h.stopped);
    let verify_bundled_code = h.verify_bundled_code;
    let hooks = oc_engine::Hooks {
        state: { let x = c(); Box::new(move |s, d| state(x.0, s, cstring(d).as_ptr())) },
        terminal: { let x = c(); Box::new(move |t| terminal(x.0, t)) },
        network_available: { let x = c(); let available = h.network_available; Box::new(move || available(x.0)) },
        physical_network: {
            let x = c();
            Box::new(move |prefer| {
                let text = take_malloced(physical_network(x.0, cstring(prefer).as_ptr()))?;
                let (gw, iface) = text.split_once('|')?;
                Some((gw.to_string(), iface.to_string()))
            })
        },
        local_dns: {
            let x = c();
            Box::new(move |iface| {
                take_malloced(local_dns(x.0, cstring(iface).as_ptr()))
                    .map(|s| s.split(',').filter(|v| !v.is_empty()).map(str::to_string).collect())
                    .unwrap_or_default()
            })
        },
        system_roots: { let x = c(); Box::new(move || take_malloced(system_roots(x.0)).filter(|p| !p.is_empty())) },
        verify_bundled_code: Box::new(move |path| {
            use std::os::unix::ffi::OsStrExt;
            CString::new(path.as_os_str().as_bytes())
                .is_ok_and(|path| verify_bundled_code(path.as_ptr()) == 1)
        }),
        stopped: { let x = c(); Box::new(move || stopped(x.0)) },
    };
    drop(ctx);
    Box::into_raw(Box::new(oc_engine::Engine::new(config, hooks, guard)))
}

#[no_mangle]
pub extern "C" fn ac_oc_free(e: *mut oc_engine::Engine) {
    if !e.is_null() {
        unsafe { drop(Box::from_raw(e)) };
    }
}
#[no_mangle]
pub extern "C" fn ac_oc_start(e: *const oc_engine::Engine) {
    if let Some(e) = unsafe { e.as_ref() } { e.start() }
}
#[no_mangle]
pub extern "C" fn ac_oc_stop(e: *const oc_engine::Engine, keep_session: u32, notify: u32) {
    // 32-bit at the Swift boundary (DESIGN.md §79.5).
    let keep_session = keep_session != 0;
    let notify = notify != 0;
    if let Some(e) = unsafe { e.as_ref() } { e.stop(keep_session, notify) }
}
#[no_mangle]
pub extern "C" fn ac_oc_kill_child(e: *const oc_engine::Engine) {
    if let Some(e) = unsafe { e.as_ref() } { e.kill_child() }
}
#[no_mangle]
pub extern "C" fn ac_oc_update_direct_domains(e: *const oc_engine::Engine, domains: *const c_char) {
    if let Some(e) = unsafe { e.as_ref() } { e.update_direct_domains(c_list(domains, '\n')) }
}
type EgressProbeWithPeer = extern "C" fn(*mut c_void, *const c_char, *mut usize, *mut u8, usize) -> *mut u8;

#[no_mangle]
pub extern "C" fn ac_oc_set_egress_probe_with_peer(
    e: *const oc_engine::Engine, ctx: *mut c_void, probe: EgressProbeWithPeer,
) {
    let address = ctx as usize;
    let Some(e) = (unsafe { e.as_ref() }) else { return };
    e.set_egress_probe(std::sync::Arc::new(move |req, actual_peer| {
        let json = CString::new(serde_json::to_string(req).ok()?).ok()?;
        let mut len = 0;
        let mut peer = [0u8; 64];
        let bytes = probe(address as *mut c_void, json.as_ptr(), &mut len, peer.as_mut_ptr(), peer.len());
        *actual_peer = CStr::from_bytes_until_nul(&peer).ok()
            .and_then(|v| v.to_str().ok()).and_then(|v| v.parse().ok());
        if bytes.is_null() { return None; }
        let result = (len <= 65_536).then(|| unsafe { std::slice::from_raw_parts(bytes, len).to_vec() });
        unsafe { libc::free(bytes.cast()) };
        result
    }));
}

#[no_mangle]
pub extern "C" fn ac_oc_retry_now(e: *const oc_engine::Engine) -> bool {
    unsafe { e.as_ref() }.is_some_and(|engine| engine.retry_now())
}

/// The gateway's extra question waiting for the user (§126), or null.
#[no_mangle]
pub extern "C" fn ac_oc_login_challenge(e: *const oc_engine::Engine) -> *mut c_char {
    unsafe { e.as_ref() }.and_then(|engine| engine.info().challenge).map(owned).unwrap_or(std::ptr::null_mut())
}

/// The user's answer to it: 1 when it went to the waiting login.
#[no_mangle]
pub extern "C" fn ac_oc_answer_challenge(e: *const oc_engine::Engine, code: *const c_char) -> u32 {
    let (Some(engine), Some(mut code)) = (unsafe { e.as_ref() }, c_str(code)) else { return 0 };
    let sent = engine.answer_challenge(&code);
    unsafe {
        for b in code.as_bytes_mut() {
            std::ptr::write_volatile(b, 0);
        }
    }
    u32::from(sent)
}

#[no_mangle]
pub extern "C" fn ac_oc_recheck_egress(e: *const oc_engine::Engine, group: u32) -> bool {
    unsafe { e.as_ref() }.is_some_and(|engine| engine.recheck_egress(group))
}

#[no_mangle]
pub extern "C" fn ac_oc_allow_egress_country(e: *const oc_engine::Engine, expected: *const c_char,
    group: u32, started: f64, country: *const c_char, evidence: *const c_char) -> *mut c_char {
    let apply = || {
        let engine = unsafe { e.as_ref() }?;
        let cfg = serde_json::from_str(&c_str(expected)?).ok()?;
        let observed = serde_json::from_str(&c_str(evidence)?).ok()?;
        let countries = engine.allow_egress_country(&cfg, group, started, &c_str(country)?, &observed)?;
        serde_json::to_string(&countries).ok()
    };
    apply().map(owned).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "C" fn ac_oc_update_egress(e: *const oc_engine::Engine, json: *const c_char) {
    let (Some(e), Some(json)) = (unsafe { e.as_ref() }, c_str(json)) else { return };
    if let Ok(cfg) = serde_json::from_str(&json) { e.update_egress(cfg); }
}

#[no_mangle]
pub extern "C" fn ac_oc_egress_status(e: *const oc_engine::Engine) -> *mut c_char {
    owned(unsafe { e.as_ref() }.map(|e| e.egress_status()).unwrap_or_else(|| "{}".into()))
}

#[no_mangle]
pub extern "C" fn ac_oc_update_drop_protection(e: *const oc_engine::Engine, on: u32) {
    // 32-bit at the Swift boundary (DESIGN.md §79.5).
    let on = on != 0;
    if let Some(e) = unsafe { e.as_ref() } { e.update_drop_protection(on) }
}
#[no_mangle]
pub extern "C" fn ac_oc_update_allow_networks(e: *const oc_engine::Engine, networks: *const c_char) {
    if let Some(e) = unsafe { e.as_ref() } { e.update_allow_networks(c_list(networks, ',')) }
}
#[no_mangle]
pub extern "C" fn ac_oc_holder(e: *const oc_engine::Engine) -> *mut c_char {
    unsafe { e.as_ref() }.map(|e| owned(e.holder())).unwrap_or(std::ptr::null_mut())
}
/// The Info JSON (free with ac_string_free).
#[no_mangle]
pub extern "C" fn ac_oc_info(e: *const oc_engine::Engine) -> *mut c_char {
    unsafe { e.as_ref() }
        .and_then(|e| serde_json::to_string(&e.info()).ok())
        .map(owned)
        .unwrap_or(std::ptr::null_mut())
}
#[no_mangle]
pub extern "C" fn ac_oc_split_status(e: *const oc_engine::Engine) -> *mut c_char {
    unsafe { e.as_ref() }.map(|e| owned(e.split_status_json())).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "C" fn ac_oc_connections_json(e: *const oc_engine::Engine) -> *mut c_char {
    let json = match unsafe { e.as_ref() } {
        Some(e) => e.connections_json(),
        None => crate::connections::to_json(&crate::connections::list(&crate::connections::Context {
            gateway_ips: Vec::new(),
            direct_addresses: Vec::new(),
            direct_networks: Vec::new(),
            names: None,
            proxy: None,
        })),
    };
    owned(json)
}

#[no_mangle]
pub extern "C" fn ac_oc_redact(line: *const c_char) -> *mut c_char {
    owned(oc_engine::redact(&c_str(line).unwrap_or_default()))
}

#[no_mangle]
pub extern "C" fn ac_oc_local_network_held_snapshot(support: *const c_char) -> bool {
    c_str(support).is_some_and(|d| oc_engine::local_network_held_snapshot(std::path::Path::new(&d)))
}

#[no_mangle]
pub extern "C" fn ac_oc_local_network_held_locked(support: *const c_char) -> bool {
    c_str(support).is_some_and(|d| oc_engine::local_network_held_locked(std::path::Path::new(&d)))
}

#[no_mangle]
pub extern "C" fn ac_oc_idle_exit_step(
    support: *const c_char,
    session_idle: u32,
    idle_checks: *mut u32,
    ledger_retries: *mut u32,
    allow_ledger_retry: u32,
) -> u32 {
    if idle_checks.is_null() || ledger_retries.is_null() {
        return 0;
    }
    let pf_held = crate::network_guard::shared().is_some_and(|g| g.is_holding_locked());
    let ledger_held = c_str(support).is_some_and(|d| crate::route_owner::held(std::path::Path::new(&d)));
    unsafe {
        oc_engine::idle_exit_step(
            session_idle != 0,
            pf_held,
            ledger_held,
            &mut *idle_checks,
            &mut *ledger_retries,
            allow_ledger_retry != 0,
        )
    }
}
#[no_mangle]
pub extern "C" fn ac_oc_undo_journal_at_start(support: *const c_char, boot: *const c_char,
                                                  test_active: u32) -> *mut c_char {
    // 32-bit at the Swift boundary (DESIGN.md §79.5).
    let test_active = test_active != 0;
    let Some(dir) = c_str(support) else { return owned("none".into()) };
    owned(crate::route_owner::restore_at_start(std::path::Path::new(&dir), c_str(boot).as_deref(), test_active))
}
#[no_mangle]
pub extern "C" fn ac_oc_was_abandoned(e: *const crate::oc_engine::Engine) -> u32 {
    unsafe { e.as_ref() }.is_some_and(|e| e.was_abandoned()) as u32
}

#[no_mangle]
pub extern "C" fn ac_oc_restore_routes_keeping_guard(support: *const c_char, boot: *const c_char,
                                                     test_active: u32, proxy_only_active: u32) {
    // 32-bit at the Swift boundary (DESIGN.md §79.5).
    let test_active = test_active != 0;
    if let Some(dir) = c_str(support) {
        oc_engine::restore_routes_keeping_guard(std::path::Path::new(&dir), c_str(boot).as_deref(), test_active, proxy_only_active != 0);
    }
}

#[no_mangle]
pub extern "C" fn ac_oc_restore_without_engine(reason: *const c_char, support: *const c_char,
                                                   boot: *const c_char, test_active: u32, proxy_only_active: u32) {
    // 32-bit at the Swift boundary (DESIGN.md §79.5).
    let test_active = test_active != 0;
    if let (Some(reason), Some(dir)) = (c_str(reason), c_str(support)) {
        oc_engine::restore_without_engine(&reason, std::path::Path::new(&dir), c_str(boot).as_deref(), test_active, proxy_only_active != 0);
    }
}

/// SystemConfiguration notifications are facts, not Swift decisions.
#[no_mangle]
pub extern "C" fn ac_oc_network_changed(engine: *const crate::oc_engine::Engine) {
    if let Some(engine) = unsafe { engine.as_ref() } { engine.network_changed(); }
}

/// System wake notification from IOKit (DESIGN §136.1).
#[no_mangle]
pub extern "C" fn ac_oc_woke(engine: *const crate::oc_engine::Engine) {
    if let Some(engine) = unsafe { engine.as_ref() } { engine.system_woke(); }
}

#[no_mangle]
pub extern "C" fn ac_oc_record_gateway_rejection(engine: *const oc_engine::Engine, incident: u64) -> bool {
    unsafe { engine.as_ref() }.is_some_and(|e| e.record_gateway_rejection(incident))
}


#[no_mangle]
pub extern "C" fn ac_oc_note_datagram(engine: *const oc_engine::Engine, json: *const c_char) -> bool {
    let Some(engine) = (unsafe { engine.as_ref() }) else { return false };
    let Some(json) = c_str(json).filter(|s| s.len() <= 512) else { return false };
    let Ok(flow) = serde_json::from_str(&json) else { return false };
    engine.note_datagram(flow);
    true
}

#[no_mangle]
pub extern "C" fn ac_oc_verified_tunnel(engine: *const oc_engine::Engine, incident: u64) -> bool {
    unsafe { engine.as_ref() }.is_some_and(|e| e.verified_tunnel(incident))
}

#[no_mangle]
pub extern "C" fn ac_oc_set_key_permission_waiting(engine: *const oc_engine::Engine, waiting: u32) -> bool {
    // 32-bit at the Swift boundary (DESIGN.md §79.5).
    let Some(engine) = (unsafe { engine.as_ref() }) else { return false };
    engine.set_key_permission_waiting(waiting != 0);
    true
}
