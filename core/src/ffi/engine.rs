//! Rule engine used by the rule tester.
//!
//! The Swift side holds an opaque `ac_engine_t` handle. All functions are
//! null-safe and return -1 on bad input; direction codes are 0 = VPN,
//! 1 = direct. Rule and engine state live behind a Mutex, so the handle
//! is safe to share across threads.

use crate::rules::{self, DefaultMode, Direction, Rule, RuleType};
use std::ffi::CStr;
use std::os::raw::{c_char, c_int};
use std::sync::Mutex;

pub struct Engine {
    rules: Mutex<Vec<Rule>>,
    default: DefaultMode,
}

/// default_mode: 0 = secure (default VPN), 1 = split (default direct).
/// Returns a null pointer on an invalid mode.
#[no_mangle]
pub extern "C" fn ac_engine_new(default_mode: c_int) -> *mut Engine {
    let default = match default_mode {
        0 => DefaultMode::Secure,
        1 => DefaultMode::Split,
        _ => return std::ptr::null_mut(),
    };
    Box::into_raw(Box::new(Engine {
        rules: Mutex::new(Vec::new()),
        default,
    }))
}

/// rule_type: 0 = app, 1 = domain, 2 = network.
/// direction: 0 = VPN, 1 = direct. Returns 0 on success, -1 on bad input.
#[no_mangle]
pub extern "C" fn ac_engine_add_rule(
    engine: *mut Engine,
    rule_type: c_int,
    target: *const c_char,
    direction: c_int,
    enabled: u32,
) -> c_int {
    // 32-bit at the Swift boundary (DESIGN.md §79.5).
    let enabled = enabled != 0;
    if engine.is_null() || target.is_null() {
        return -1;
    }
    let rule_type = match rule_type {
        0 => RuleType::App,
        1 => RuleType::Domain,
        2 => RuleType::Network,
        _ => return -1,
    };
    let direction = match direction {
        0 => Direction::Vpn,
        1 => Direction::Direct,
        _ => return -1,
    };
    let target = unsafe {
        match CStr::from_ptr(target).to_str() {
            Ok(s) => s.to_owned(),
            Err(_) => return -1,
        }
    };
    let engine = unsafe { &*engine };
    engine.rules.lock().unwrap().push(Rule {
        rule_type,
        target,
        direction,
        enabled,
    });
    0
}

/// Resolves the route and writes the machine-readable reason
/// code (see rules::resolve: "lan-hard-rule", "app-rule",
/// "app-conflict->vpn", "domain-rule", "domain-conflict->vpn",
/// "network-rule", "network-conflict->vpn", "default-secure",
/// "default-split") into out_reason as a NUL-terminated string,
/// truncated to buf_len - 1 bytes when the buffer is short.
/// Returns 0 (VPN), 1 (direct), or -1 on bad input (null engine,
/// null inputs, or null/zero-length reason buffer); on -1 nothing is
/// written. The rule tester UI shows direction + reason together.
#[no_mangle]
pub extern "C" fn ac_engine_resolve_detail(
    engine: *mut Engine,
    app: *const c_char,
    domain: *const c_char,
    ip: *const c_char,
    out_reason: *mut c_char,
    buf_len: usize,
) -> c_int {
    if engine.is_null()
        || app.is_null()
        || domain.is_null()
        || ip.is_null()
        || out_reason.is_null()
        || buf_len == 0
    {
        return -1;
    }
    let read = |p: *const c_char| unsafe { CStr::from_ptr(p).to_str().ok() };
    let (Some(app), Some(domain), Some(ip)) = (read(app), read(domain), read(ip)) else {
        return -1;
    };
    let engine = unsafe { &*engine };
    let rules = engine.rules.lock().unwrap();
    let (direction, reason) = rules::resolve(app, domain, ip, &rules, engine.default);
    let bytes = reason.as_bytes();
    let writable = buf_len - 1;
    let n = bytes.len().min(writable);
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), out_reason as *mut u8, n);
        *out_reason.add(n) = 0;
    }
    match direction {
        Direction::Vpn => 0,
        Direction::Direct => 1,
    }
}

#[no_mangle]
pub extern "C" fn ac_engine_free(engine: *mut Engine) {
    if !engine.is_null() {
        unsafe {
            drop(Box::from_raw(engine));
        }
    }
}
