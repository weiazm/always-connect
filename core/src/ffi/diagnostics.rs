//! Network checks, traffic counters, and diagnostic exports.

use super::{c_str, owned};
use std::ffi::{c_char, CStr, CString};

/// Speeds for the connections page (DESIGN.md §四十五): `rows` is the
/// ConnectionRow JSON array the page shows; returns the Speeds JSON (free
/// with ac_string_free), null on bad input. Keeps one snapshot until
/// ac_traffic_stop.
#[no_mangle]
pub extern "C" fn ac_traffic_sample(rows: *const c_char) -> *mut c_char {
    c_str(rows)
        .map(|rows| crate::traffic::sample_json(&rows))
        .filter(|json| !json.is_empty())
        .and_then(|json| CString::new(json).ok())
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

/// The connections page closed: the snapshot goes.
#[no_mangle]
pub extern "C" fn ac_traffic_stop() {
    crate::traffic::stop();
}

/// The panel's speed totals (DESIGN.md §45.4): Totals JSON (free with
/// ac_string_free). One sysctl, no process; keeps one snapshot until
/// ac_speed_totals_stop. `proxy` (may be null): the background service's
/// proxied-byte totals as ProxyBytes JSON (§69.17).
#[no_mangle]
pub extern "C" fn ac_speed_totals(proxy: *const c_char) -> *mut c_char {
    let proxy = c_str(proxy).and_then(|text| serde_json::from_str::<crate::traffic::ProxyBytes>(&text).ok());
    serde_json::to_string(&crate::traffic::sample_totals_with(proxy))
        .ok()
        .and_then(|json| CString::new(json).ok())
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "C" fn ac_speed_totals_stop() {
    crate::traffic::stop_totals();
}

/// Report from an export snapshot. Returns null for invalid input.
/// The caller frees the returned UTF-8 string with ac_string_free.
#[no_mangle]
pub extern "C" fn ac_diagnostics_report(json: *const c_char) -> *mut c_char {
    if json.is_null() {
        return std::ptr::null_mut();
    }
    unsafe { CStr::from_ptr(json) }
        .to_str()
        .ok()
        .and_then(crate::diagnostics::report)
        .and_then(|text| CString::new(text).ok())
        .map_or(std::ptr::null_mut(), CString::into_raw)
}

/// Existing leak-check RPC uses this read-only Rust implementation.
#[no_mangle]
pub extern "C" fn ac_lan_network_check() -> *mut c_char {
    owned(serde_json::to_string(&crate::network_check::run_lan()).unwrap_or_default())
}

#[no_mangle]
pub extern "C" fn ac_network_check_without_engine() -> *mut c_char {
    use crate::network_check;
    let guard = crate::network_guard::shared();
    let snapshot = || guard.as_ref().and_then(|g| g.held_record());
    let before = snapshot();
    let mut rows = if let Some(expected) = before.as_ref().and_then(network_check::held_own_expected) {
        network_check::run(&expected)
    } else {
        let expected = before.as_ref().filter(|r| r.holder == crate::network_guard::CISCO_HOLDER)
            .map(|r| network_check::cisco_expected(&r.inputs)).unwrap_or_default();
        network_check::run_cisco(&expected)
    };
    if before != snapshot() { rows = network_check::changed(); }
    owned(serde_json::to_string(&rows).unwrap_or_else(|_| "[]".into()))
}

#[no_mangle]
pub extern "C" fn ac_oc_network_check(engine: *const crate::oc_engine::Engine) -> *mut c_char {
    let Some(engine) = (unsafe { engine.as_ref() }) else { return std::ptr::null_mut() };
    CString::new(engine.run_network_check()).map(CString::into_raw).unwrap_or(std::ptr::null_mut())
}


/// `AlwaysConnectHelper leak-probe <plan>` child (§63): runs as nobody.
#[no_mangle]
pub extern "C" fn ac_leak_probe_child(plan: *const c_char) -> *mut c_char {
    c_str(plan).and_then(|plan| crate::leak_probe::child_main(&plan)).map(owned).unwrap_or(std::ptr::null_mut())
}

/// Returns only recognized external daemon names. Process arguments are never read.
#[no_mangle]
pub extern "C" fn ac_neighbor_daemons() -> *mut c_char {
    let out = crate::network_check::read_command("/bin/ps", &["-axo".into(), "comm=".into()],
        std::time::Duration::from_secs(1));
    if !out.ok { return std::ptr::null_mut(); }
    let names = crate::network_neighbors::external_daemons(&out.text);
    CString::new(names.into_iter().collect::<Vec<_>>().join(",")).unwrap().into_raw()
}
