//! Update decisions and on-demand connection rules.

use super::c_str;
use std::ffi::{c_char, CString};

/// Which GitHub Release the App should point at: `current` is this App's
/// version, `releases` the body of the releases list, `skipped` the
/// version the user dismissed (may be null). Returns the decision as JSON
/// (`status`: newer / skipped / current / unreadable); free with
/// ac_string_free.
#[no_mangle]
pub extern "C" fn ac_update_decide(
    current: *const c_char,
    releases: *const c_char,
    skipped: *const c_char,
) -> *mut c_char {
    let decision = crate::update_check::decide(
        &c_str(current).unwrap_or_default(),
        &c_str(releases).unwrap_or_default(),
        c_str(skipped).as_deref().filter(|s| !s.is_empty()),
    );
    CString::new(crate::update_check::to_json(&decision))
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

/// First-match on-demand decision as JSON; release with ac_string_free.
#[no_mangle]
pub extern "C" fn ac_on_demand_decide(request: *const c_char) -> *mut c_char {
    let answer = c_str(request)
        .and_then(|s| serde_json::from_str::<crate::on_demand::Request>(&s).ok())
        .map(|r| crate::on_demand::decide(&r));
    CString::new(serde_json::to_string(&answer).unwrap_or_default())
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}
/// Apply one policy event; release the returned JSON with ac_string_free.
#[no_mangle]
pub extern "C" fn ac_on_demand_transition(request: *const c_char) -> *mut c_char {
    let answer = c_str(request)
        .and_then(|s| serde_json::from_str::<crate::on_demand::Transition>(&s).ok())
        .map(crate::on_demand::transition);
    CString::new(serde_json::to_string(&answer).unwrap_or_default())
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}
/// Build a probe with a caller-supplied random transaction_id, or parse a reply.
/// DNS reply requests must include the original query bytes. Free with ac_string_free.
#[no_mangle]
pub extern "C" fn ac_on_demand_probe(request: *const c_char) -> *mut c_char {
    let answer = c_str(request)
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
        .map(|v| {
            if let Some(bytes) = v.get("bytes") {
                let bytes = serde_json::from_value::<Vec<u8>>(bytes.clone()).unwrap_or_default();
                let query =
                    serde_json::from_value::<Vec<u8>>(v["query"].clone()).unwrap_or_default();
                crate::on_demand::probe_reply(v["kind"].as_str().unwrap_or(""), &bytes, &query)
            } else {
                v["transaction_id"]
                    .as_u64()
                    .and_then(|id| u16::try_from(id).ok())
                    .and_then(|id| {
                        serde_json::from_value::<crate::on_demand::Probe>(v)
                            .ok()
                            .and_then(|p| crate::on_demand::probe_plan(&p, id))
                    })
                    .and_then(|p| serde_json::to_value(p).ok())
                    .unwrap_or(serde_json::Value::Null)
            }
        });
    CString::new(serde_json::to_string(&answer).unwrap_or_default())
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

/// Validate a stored rule without system I/O; free with ac_string_free.
#[no_mangle]
pub extern "C" fn ac_on_demand_validate(request: *const c_char) -> *mut c_char {
    let result = c_str(request)
        .and_then(|s| serde_json::from_str::<crate::on_demand::Rule>(&s).ok())
        .map(|r| crate::on_demand::validation(&r))
        .unwrap_or_else(
            || serde_json::json!({"valid":false,"weak":false,"error":"规则格式无效。"}),
        );
    CString::new(result.to_string()).unwrap().into_raw()
}

/// Pure on-demand lifecycle reducer. Free the returned JSON with ac_string_free.
#[no_mangle]
pub extern "C" fn ac_on_demand_step(request: *const c_char) -> *mut c_char {
    c_str(request)
        .and_then(|s| serde_json::from_str(&s).ok())
        .map(crate::on_demand::runtime::step)
        .and_then(|v| CString::new(v.to_string()).ok())
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

/// Protected-login retry state machine (DESIGN §106).
#[no_mangle]
pub extern "C" fn ac_protected_login_retry_new() -> *mut crate::protected_login::ProtectedLoginRetry {
    Box::into_raw(Box::new(crate::protected_login::ProtectedLoginRetry::default()))
}

#[no_mangle]
pub extern "C" fn ac_protected_login_retry_free(
    state: *mut crate::protected_login::ProtectedLoginRetry,
) {
    if !state.is_null() {
        unsafe { drop(Box::from_raw(state)) };
    }
}

/// Delay in ms, or zero if this attempt should stop.
/// `reason`: 0 = Service, 1 = PhysicalNetwork, 2 = PreviousStop.
#[no_mangle]
pub extern "C" fn ac_protected_login_retry_wait(
    state: *mut crate::protected_login::ProtectedLoginRetry,
    reason: u32,
    automatic: u32,
) -> u32 {
    use crate::protected_login::WaitFor;
    let reason = match reason {
        1 => WaitFor::PhysicalNetwork,
        2 => WaitFor::PreviousStop,
        _ => WaitFor::Service,
    };
    unsafe { state.as_mut() }
        .and_then(|state| state.wait(reason, automatic != 0))
        .unwrap_or(0)
}

/// Zero ignores the timer, one starts a new attempt, and other values wait in ms.
#[no_mangle]
pub extern "C" fn ac_protected_login_retry_fire(
    state: *mut crate::protected_login::ProtectedLoginRetry,
    physical_ready: u32,
) -> u32 {
    use crate::protected_login::TimerAction;
    match unsafe { state.as_mut() }.map(|state| state.on_timer_fire(physical_ready != 0)) {
        Some(TimerAction::Retry) => 1,
        Some(TimerAction::Wait(delay)) => delay,
        _ => 0,
    }
}

#[no_mangle]
pub extern "C" fn ac_protected_login_retry_reset(
    state: *mut crate::protected_login::ProtectedLoginRetry,
) {
    if let Some(state) = unsafe { state.as_mut() } {
        state.reset();
    }
}

#[no_mangle]
pub extern "C" fn ac_protected_login_retry_waiting_for_network(
    state: *const crate::protected_login::ProtectedLoginRetry,
) -> u32 {
    unsafe { state.as_ref() }
        .is_some_and(crate::protected_login::ProtectedLoginRetry::waiting_for_network) as u32
}

#[no_mangle]
pub extern "C" fn ac_protected_login_retry_waiting_for_previous_stop(
    state: *const crate::protected_login::ProtectedLoginRetry,
) -> u32 {
    unsafe { state.as_ref() }
        .is_some_and(crate::protected_login::ProtectedLoginRetry::waiting_for_previous_stop) as u32
}

#[no_mangle]
pub extern "C" fn ac_protected_login_retry_pending(
    state: *const crate::protected_login::ProtectedLoginRetry,
) -> u32 {
    unsafe { state.as_ref() }
        .is_some_and(crate::protected_login::ProtectedLoginRetry::pending) as u32
}

/// Returns 1 if non-root test environment overrides are allowed (either compiled
/// with `test-stubs` or authorized by the root-owned marker at
/// `/Library/Application Support/AlwaysConnect-test-env`), else 0 (DESIGN §149).
#[no_mangle]
pub extern "C" fn ac_test_env_overrides_allowed() -> u32 {
    u32::from(crate::test_env::overrides_allowed())
}

/// Service-restart state re-read state machine (DESIGN §162).
#[no_mangle]
pub extern "C" fn ac_service_sync_new() -> *mut crate::service_sync::ServiceSync {
    Box::into_raw(Box::new(crate::service_sync::ServiceSync::default()))
}

#[no_mangle]
pub extern "C" fn ac_service_sync_free(state: *mut crate::service_sync::ServiceSync) {
    if !state.is_null() {
        unsafe { drop(Box::from_raw(state)) };
    }
}

#[no_mangle]
pub extern "C" fn ac_service_sync_begin(state: *mut crate::service_sync::ServiceSync) -> u32 {
    unsafe { state.as_mut() }
        .map(crate::service_sync::ServiceSync::begin)
        .unwrap_or(0)
}

/// 0 = ignore, 1 = synced, 2 = exhausted, >= 100 = retry delay in milliseconds.
#[no_mangle]
pub extern "C" fn ac_service_sync_result(
    state: *mut crate::service_sync::ServiceSync,
    generation: u32,
    status_ok: u32,
    held_ok: u32,
) -> u32 {
    use crate::service_sync::SyncDecision;
    match unsafe { state.as_mut() }
        .map(|s| s.on_result(generation, status_ok != 0, held_ok != 0))
    {
        Some(SyncDecision::Synced) => 1,
        Some(SyncDecision::Exhausted) => 2,
        Some(SyncDecision::RetryAfterMs(ms)) => ms,
        _ => 0,
    }
}

#[no_mangle]
pub extern "C" fn ac_service_sync_cancel(state: *mut crate::service_sync::ServiceSync) {
    if let Some(state) = unsafe { state.as_mut() } {
        state.cancel();
    }
}

#[no_mangle]
pub extern "C" fn ac_service_sync_note_synced(state: *mut crate::service_sync::ServiceSync) {
    if let Some(state) = unsafe { state.as_mut() } {
        state.note_synced();
    }
}

#[no_mangle]
pub extern "C" fn ac_service_sync_active(state: *const crate::service_sync::ServiceSync) -> u32 {
    unsafe { state.as_ref() }
        .is_some_and(crate::service_sync::ServiceSync::active) as u32
}
