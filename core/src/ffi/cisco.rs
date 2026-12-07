//! Cisco connection lifecycle and profile import.

use super::{c_list, c_str, cstring, take_malloced, Ctx};
use crate::cisco;
use std::ffi::{c_char, c_void, CString};
use std::os::raw::c_int;
use std::time::Duration;

/// The App's side of the Cisco engine; `ctx` is handed back to every
/// call and released (`release`) when the engine is freed.
#[repr(C)]
pub struct AcCiscoHooks {
    pub ctx: *mut c_void,
    pub state: extern "C" fn(*mut c_void, c_int, *const c_char),
    pub terminal: extern "C" fn(*mut c_void, c_int),
    pub kill_switch: extern "C" fn(*mut c_void, c_int, *const c_char, *const c_char, u64),
    /// Fills three malloc'd strings (entry, username, password); false = none.
    pub credentials: extern "C" fn(*mut c_void, *mut *mut c_char, *mut *mut c_char, *mut *mut c_char) -> bool,
    pub network_available: extern "C" fn(*mut c_void) -> bool,
    pub before_login: extern "C" fn(*mut c_void),
    pub owned: extern "C" fn(*mut c_void, bool),
    pub log: extern "C" fn(*mut c_void, *const c_char),
    pub disconnected: extern "C" fn(*mut c_void),
    pub release: extern "C" fn(*mut c_void),
}

#[no_mangle]
pub extern "C" fn ac_cisco_new(cli: *const c_char, approval_minimum_ms: u32, monitor_ms: u32,
                               hooks: *const AcCiscoHooks) -> *mut cisco::Engine {
    let (Some(cli), Some(h)) = (c_str(cli), unsafe { hooks.as_ref() }) else { return std::ptr::null_mut() };
    let ctx = std::sync::Arc::new(Ctx(h.ctx, h.release));
    let (state, terminal, kill_switch, credentials) = (h.state, h.terminal, h.kill_switch, h.credentials);
    let (before_login, owned, log, disconnected) = (h.before_login, h.owned, h.log, h.disconnected);
    let c = || std::sync::Arc::clone(&ctx);
    let hooks = cisco::Hooks {
        state: { let x = c(); Box::new(move |s, d| state(x.0, s, cstring(d).as_ptr())) },
        terminal: { let x = c(); Box::new(move |code| terminal(x.0, code)) },
        kill_switch: {
            let x = c();
            Box::new(move |mode, tun, gws, request| kill_switch(x.0, mode, cstring(tun).as_ptr(), cstring(&gws.join(",")).as_ptr(), request))
        },
        credentials: {
            let x = c();
            Box::new(move || {
                let (mut e, mut u, mut p) = (std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut());
                let ok = credentials(x.0, &mut e, &mut u, &mut p);
                let (e, u, p) = (take_malloced(e), take_malloced(u), take_malloced(p));
                match (ok, e, u, p) {
                    (true, Some(entry), Some(username), Some(password)) => Some(cisco::Credentials { entry, username, password }),
                    _ => None,
                }
            })
        },
        network_available: { let x = c(); let available = h.network_available; Box::new(move || available(x.0)) },
        before_login: { let x = c(); Box::new(move || before_login(x.0)) },
        owned: { let x = c(); Box::new(move |o| owned(x.0, o)) },
        log: { let x = c(); Box::new(move |l| log(x.0, cstring(l).as_ptr())) },
        disconnected: { let x = c(); Box::new(move || disconnected(x.0)) },
    };
    drop(ctx);
    let monitor = if monitor_ms == 0 { cisco::MONITOR } else { Duration::from_millis(monitor_ms as u64) };
    let config = cisco::Config { cli, approval_timeout_minimum: Duration::from_millis(approval_minimum_ms as u64), monitor };
    Box::into_raw(Box::new(cisco::Engine::new(config, hooks)))
}

#[no_mangle]
pub extern "C" fn ac_cisco_connect(e: *const cisco::Engine) {
    if let Some(e) = unsafe { e.as_ref() } { e.connect() }
}
#[no_mangle]
pub extern "C" fn ac_cisco_disconnect(e: *const cisco::Engine) {
    if let Some(e) = unsafe { e.as_ref() } { e.disconnect() }
}

#[no_mangle]
pub extern "C" fn ac_cisco_protection_pending(e: *const cisco::Engine, request: u64) -> bool {
    unsafe { e.as_ref() }.is_some_and(|e| e.protection_pending(request))
}

#[no_mangle]
pub extern "C" fn ac_cisco_protection_reply(e: *const cisco::Engine, request: u64, applied: u32) {
    // 32-bit at the Swift boundary (DESIGN.md §79.5).
    let applied = applied != 0;
    if let Some(e) = unsafe { e.as_ref() } { e.protection_reply(request, applied); }
}
/// Delivers an OS network-change event; availability and debounce stay in Rust.
#[no_mangle]
pub extern "C" fn ac_cisco_network_changed(e: *const cisco::Engine) {
    if let Some(e) = unsafe { e.as_ref() } { e.network_changed(); }
}

#[no_mangle]
pub extern "C" fn ac_cisco_retry_now(e: *const cisco::Engine) {
    if let Some(e) = unsafe { e.as_ref() } { e.retry_now() }
}

#[no_mangle]
pub extern "C" fn ac_cisco_rearm(e: *const cisco::Engine) {
    if let Some(e) = unsafe { e.as_ref() } { e.rearm() }
}
#[no_mangle]
pub extern "C" fn ac_cisco_refresh(e: *const cisco::Engine) {
    if let Some(e) = unsafe { e.as_ref() } { e.refresh() }
}
#[no_mangle]
pub extern "C" fn ac_cisco_is_managing(e: *const cisco::Engine) -> bool {
    unsafe { e.as_ref() }.is_some_and(|e| e.is_managing())
}
#[no_mangle]
pub extern "C" fn ac_cisco_episode_retries(e: *const cisco::Engine) -> u32 {
    unsafe { e.as_ref() }.map_or(0, |e| e.episode_retries())
}

/// Sanitized, bounded memory-only timeline; free with ac_string_free.
/// Does not enqueue work or wait for a Cisco CLI operation to finish.
#[no_mangle]
pub extern "C" fn ac_cisco_timeline(e: *const cisco::Engine) -> *mut c_char {
    let text = unsafe { e.as_ref() }.map_or_else(
        || "Cisco 引擎尚未启动\n".to_string(),
        cisco::Engine::timeline_text,
    );
    CString::new(text).unwrap().into_raw()
}

/// Runs the Cisco CLI once (`args` newline-separated); the output (free
/// with ac_string_free), the exit status in `*status`.
#[no_mangle]
pub extern "C" fn ac_cisco_run(cli: *const c_char, args: *const c_char, input: *const c_char, timeout_ms: u32,
                               status: *mut c_int) -> *mut c_char {
    let Some(cli) = c_str(cli) else { return std::ptr::null_mut() };
    let args = c_list(args, '\n');
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let input = c_str(input);
    let r = cisco::run(&cli, &args, input.as_deref(), Duration::from_millis(timeout_ms as u64), &mut |_| {}, &mut |_| {});
    if !status.is_null() {
        unsafe { *status = r.status };
    }
    CString::new(r.output.replace('\0', "")).map(CString::into_raw).unwrap_or(std::ptr::null_mut())
}

/// The last ">> state: X" in a CLI output, or null.
#[no_mangle]
pub extern "C" fn ac_cisco_parse_state(output: *const c_char) -> *mut c_char {
    c_str(output).and_then(|o| cisco::parse_state(&o)).and_then(|s| CString::new(s).ok()).map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

/// The tunnel interface holding the default route, or null.
#[no_mangle]
pub extern "C" fn ac_default_route_tunnel() -> *mut c_char {
    cisco::default_route_tunnel().and_then(|s| CString::new(s).ok()).map(CString::into_raw).unwrap_or(std::ptr::null_mut())
}

/// The server list merged with the Mac's Cisco profiles (DESIGN.md
/// §三十八): request and result are JSON (cisco_import::SyncRequest /
/// SyncResult). Free the result with ac_string_free.
#[no_mangle]
pub extern "C" fn ac_cisco_sync(request: *const c_char) -> *mut c_char {
    let request: crate::cisco_import::SyncRequest =
        c_str(request).and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
    serde_json::to_string(&crate::cisco_import::sync(&request))
        .ok()
        .and_then(|s| CString::new(s).ok())
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

/// Cisco's server entries and last connection, read-only (JSON,
/// cisco_import::Snapshot). Free the result with ac_string_free.
#[no_mangle]
pub extern "C" fn ac_cisco_snapshot(request: *const c_char) -> *mut c_char {
    let request: crate::cisco_import::SnapshotRequest =
        c_str(request).and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
    serde_json::to_string(&crate::cisco_import::snapshot(&request))
        .ok()
        .and_then(|s| CString::new(s).ok())
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}
