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

/// Protected-login retry state machine (DESIGN §69.10, §100.2).
#[no_mangle]
pub extern "C" fn ac_protected_login_retry_new() -> *mut crate::protected_login::ProtectedLoginRetry {
    Box::into_raw(Box::new(crate::protected_login::ProtectedLoginRetry::new()))
}

#[no_mangle]
pub extern "C" fn ac_protected_login_retry_free(
    state: *mut crate::protected_login::ProtectedLoginRetry,
) {
    if !state.is_null() {
        unsafe { drop(Box::from_raw(state)) };
    }
}

/// Returns retry delay in ms (1500) when another attempt should be scheduled, or 0 when exhausted.
#[no_mangle]
pub extern "C" fn ac_protected_login_retry_no_answer(
    state: *mut crate::protected_login::ProtectedLoginRetry,
) -> u32 {
    unsafe { state.as_mut() }
        .and_then(crate::protected_login::ProtectedLoginRetry::on_no_answer)
        .unwrap_or(0)
}

/// Returns 1 if a pending retry timer fired and was consumed, 0 otherwise.
#[no_mangle]
pub extern "C" fn ac_protected_login_retry_fire(
    state: *mut crate::protected_login::ProtectedLoginRetry,
) -> u32 {
    unsafe { state.as_mut() }
        .is_some_and(crate::protected_login::ProtectedLoginRetry::on_timer_fire) as u32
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
pub extern "C" fn ac_protected_login_retry_count(
    state: *const crate::protected_login::ProtectedLoginRetry,
) -> u32 {
    unsafe { state.as_ref() }
        .map_or(0, crate::protected_login::ProtectedLoginRetry::retries)
}

#[no_mangle]
pub extern "C" fn ac_protected_login_retry_pending(
    state: *const crate::protected_login::ProtectedLoginRetry,
) -> u32 {
    unsafe { state.as_ref() }
        .is_some_and(crate::protected_login::ProtectedLoginRetry::pending) as u32
}
