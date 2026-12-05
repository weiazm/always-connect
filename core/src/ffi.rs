//! C ABI for the Swift app shell.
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

/// Engine version string (static, never freed by the caller).
#[no_mangle]
pub extern "C" fn ac_version() -> *const c_char {
    b"0.1.0\0".as_ptr() as *const c_char
}

#[cfg(target_os = "macos")]
#[no_mangle]
pub extern "C" fn ac_network_fallback_arm(boot: *const c_char, uid: u32, deadline: i64) -> c_int {
    network_fallback_reply(boot, |boot| crate::network_fallback::macos::arm(boot, uid, deadline))
}

#[cfg(target_os = "macos")]
#[no_mangle]
pub extern "C" fn ac_network_fallback_disarm(boot: *const c_char, uid: u32) -> c_int {
    network_fallback_reply(boot, |boot| crate::network_fallback::macos::disarm(boot, uid))
}

/// Arm and return `{"code":N,"receipt":{...}|null}` (§94.9); code as in
/// `network_fallback_reply`.
#[cfg(target_os = "macos")]
#[no_mangle]
pub extern "C" fn ac_network_fallback_arm_receipt(boot: *const c_char, uid: u32, deadline: i64) -> *mut c_char {
    use std::io::ErrorKind;
    let Some(boot) = read_cstr(boot).filter(|boot| !boot.is_empty()) else {
        return owned(serde_json::json!({"code": 3, "receipt": null}).to_string());
    };
    let (code, receipt) = match crate::network_fallback::macos::arm_with_receipt(&boot, uid, deadline) {
        Ok(receipt) => (0, Some(receipt)),
        Err(error) => (match error.kind() {
            ErrorKind::InvalidInput => 1,
            ErrorKind::AlreadyExists | ErrorKind::WouldBlock => 2,
            _ => 3,
        }, None),
    };
    owned(serde_json::json!({"code": code, "receipt": receipt}).to_string())
}

/// Disarm and return `{"code":N,"report":{...}|null}` (§94.9); code as in
/// `network_fallback_reply`.
#[cfg(target_os = "macos")]
#[no_mangle]
pub extern "C" fn ac_network_fallback_disarm_report(boot: *const c_char, uid: u32) -> *mut c_char {
    use std::io::ErrorKind;
    let Some(boot) = read_cstr(boot).filter(|boot| !boot.is_empty()) else {
        return owned(serde_json::json!({"code": 3, "report": null}).to_string());
    };
    let (code, report) = match crate::network_fallback::macos::disarm_with_report(&boot, uid) {
        Ok(report) => (0, Some(report)),
        Err(error) => (match error.kind() {
            ErrorKind::InvalidInput => 1,
            ErrorKind::AlreadyExists | ErrorKind::WouldBlock => 2,
            _ => 3,
        }, None),
    };
    owned(serde_json::json!({"code": code, "report": report}).to_string())
}

#[cfg(target_os = "macos")]
fn network_fallback_reply(boot: *const c_char, call: impl FnOnce(&str) -> std::io::Result<()>) -> c_int {
    use std::io::ErrorKind;
    let Some(boot) = read_cstr(boot).filter(|boot| !boot.is_empty()) else { return 3 };
    match call(&boot).map_err(|error| error.kind()) {
        Ok(()) => 0,
        Err(ErrorKind::InvalidInput) => 1,
        Err(ErrorKind::AlreadyExists | ErrorKind::WouldBlock) => 2,
        Err(_) => 3,
    }
}

#[cfg(target_os = "macos")]
#[no_mangle]
pub extern "C" fn ac_network_fallback_run(boot: *const c_char) -> c_int {
    read_cstr(boot).map_or(1, |boot| crate::network_fallback::macos::run(&boot))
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

/// Returns 0 (VPN), 1 (direct), or -1 on bad input.
#[no_mangle]
pub extern "C" fn ac_engine_resolve(
    engine: *mut Engine,
    app: *const c_char,
    domain: *const c_char,
    ip: *const c_char,
) -> c_int {
    if engine.is_null() || app.is_null() || domain.is_null() || ip.is_null() {
        return -1;
    }
    let read = |p: *const c_char| unsafe { CStr::from_ptr(p).to_str().ok() };
    let (Some(app), Some(domain), Some(ip)) = (read(app), read(domain), read(ip)) else {
        return -1;
    };
    let engine = unsafe { &*engine };
    let rules = engine.rules.lock().unwrap();
    match rules::resolve(app, domain, ip, &rules, engine.default).0 {
        Direction::Vpn => 0,
        Direction::Direct => 1,
    }
}

/// Like ac_engine_resolve, but also writes the machine-readable reason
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

// ---- Session driver (core/src/session.rs) ----
//
// Action codes returned by every ac_session_* call:
//   0 = NoAction, 1 = ReconnectInProcess, 2 = Reauthenticate,
//   3 = WaitApproval, 4 = StopNeedsUser, 5 = TornDown, 6 = Ignored.
// The delay/timeout seconds for actions 1/2/3 are written to
// `delay_secs_out` when it is non-null, else ignored.
// State codes (ac_session_state):
//   0 = Disconnected, 1 = Connecting, 2 = Authenticating,
//   3 = AwaitingApproval, 4 = Connected, 5 = Reconnecting; -1 on null.
// AuthOutcome codes in: 0 = Success, 1 = NeedsApproval, 2 = Rejected,
// 3 = Transient; any other code returns Ignored and leaves the driver
// untouched. Null handles return Ignored (state: -1) and never crash.

use crate::session::{AuthOutcome, DriverAction, SessionDriver};
use crate::state_machine::SessionStatus;

pub struct SessionHandle {
    driver: Mutex<SessionDriver>,
}

fn encode_action(action: DriverAction, delay_secs_out: *mut f64) -> c_int {
    let (code, secs) = match action {
        DriverAction::NoAction => (0, 0.0),
        DriverAction::ReconnectInProcess { delay } => (1, delay.as_secs_f64()),
        DriverAction::Reauthenticate { delay } => (2, delay.as_secs_f64()),
        DriverAction::WaitApproval { timeout } => (3, timeout.as_secs_f64()),
        DriverAction::StopNeedsUser => (4, 0.0),
        DriverAction::TornDown => (5, 0.0),
        DriverAction::Ignored => (6, 0.0),
    };
    if !delay_secs_out.is_null() {
        unsafe {
            *delay_secs_out = secs;
        }
    }
    code
}

fn encode_state(state: SessionStatus) -> c_int {
    match state {
        SessionStatus::Disconnected => 0,
        SessionStatus::Connecting => 1,
        SessionStatus::Authenticating => 2,
        SessionStatus::AwaitingApproval => 3,
        SessionStatus::Connected => 4,
        SessionStatus::Reconnecting => 5,
    }
}

#[no_mangle]
pub extern "C" fn ac_session_new(seed: u64) -> *mut SessionHandle {
    Box::into_raw(Box::new(SessionHandle {
        driver: Mutex::new(SessionDriver::new(seed)),
    }))
}

#[no_mangle]
pub extern "C" fn ac_session_free(handle: *mut SessionHandle) {
    if !handle.is_null() {
        unsafe {
            drop(Box::from_raw(handle));
        }
    }
}

#[no_mangle]
pub extern "C" fn ac_session_state(handle: *mut SessionHandle) -> c_int {
    if handle.is_null() {
        return -1;
    }
    let handle = unsafe { &*handle };
    encode_state(handle.driver.lock().unwrap().state)
}

#[no_mangle]
pub extern "C" fn ac_session_start(
    handle: *mut SessionHandle,
    delay_secs_out: *mut f64,
) -> c_int {
    if handle.is_null() {
        return 6;
    }
    let handle = unsafe { &*handle };
    let action = handle.driver.lock().unwrap().start();
    encode_action(action, delay_secs_out)
}

#[no_mangle]
pub extern "C" fn ac_session_authenticated(
    handle: *mut SessionHandle,
    delay_secs_out: *mut f64,
) -> c_int {
    if handle.is_null() {
        return 6;
    }
    let handle = unsafe { &*handle };
    let action = handle.driver.lock().unwrap().on_authenticated();
    encode_action(action, delay_secs_out)
}

#[no_mangle]
pub extern "C" fn ac_session_drop(
    handle: *mut SessionHandle,
    cookie_alive: bool,
    delay_secs_out: *mut f64,
) -> c_int {
    if handle.is_null() {
        return 6;
    }
    let handle = unsafe { &*handle };
    let action = handle
        .driver
        .lock()
        .unwrap()
        .on_drop(cookie_alive);
    encode_action(action, delay_secs_out)
}

#[no_mangle]
pub extern "C" fn ac_session_reconnected(
    handle: *mut SessionHandle,
    delay_secs_out: *mut f64,
) -> c_int {
    if handle.is_null() {
        return 6;
    }
    let handle = unsafe { &*handle };
    let action = handle.driver.lock().unwrap().on_reconnected();
    encode_action(action, delay_secs_out)
}

#[no_mangle]
pub extern "C" fn ac_session_auth_outcome(
    handle: *mut SessionHandle,
    outcome: c_int,
    delay_secs_out: *mut f64,
) -> c_int {
    if handle.is_null() {
        return 6;
    }
    let outcome = match outcome {
        0 => AuthOutcome::Success,
        1 => AuthOutcome::NeedsApproval,
        2 => AuthOutcome::Rejected,
        3 => AuthOutcome::Transient,
        _ => return 6,
    };
    let handle = unsafe { &*handle };
    let action = handle.driver.lock().unwrap().on_auth_outcome(outcome);
    encode_action(action, delay_secs_out)
}

#[no_mangle]
pub extern "C" fn ac_session_approved(
    handle: *mut SessionHandle,
    delay_secs_out: *mut f64,
) -> c_int {
    if handle.is_null() {
        return 6;
    }
    let handle = unsafe { &*handle };
    let action = handle.driver.lock().unwrap().on_approved();
    encode_action(action, delay_secs_out)
}

#[no_mangle]
pub extern "C" fn ac_session_approval_timeout(
    handle: *mut SessionHandle,
    delay_secs_out: *mut f64,
) -> c_int {
    if handle.is_null() {
        return 6;
    }
    let handle = unsafe { &*handle };
    let action = handle.driver.lock().unwrap().on_approval_timeout();
    encode_action(action, delay_secs_out)
}

#[no_mangle]
pub extern "C" fn ac_session_manual_disconnect(
    handle: *mut SessionHandle,
    delay_secs_out: *mut f64,
) -> c_int {
    if handle.is_null() {
        return 6;
    }
    let handle = unsafe { &*handle };
    let action = handle.driver.lock().unwrap().on_manual_disconnect();
    encode_action(action, delay_secs_out)
}

// ---- pf anchor generation (core/src/pf.rs) ----
//
// ac_pf_generate returns a malloc'd C string the caller frees with
// ac_string_free, or null on bad input (null pointers, non-UTF8,
// invalid networks/IPs, empty gateway list). The three list arguments
// (gateways, allowed networks, local DNS servers) are comma-separated;
// surrounding whitespace is trimmed; an empty allow or DNS list is
// valid. The final argument is a flag set: bit 0 selects the connected
// set (DESIGN.md §17.5; 0 = blocking set, the fail-closed default),
// bit 1 lets DNS out to any address (§二十一), bit 2 declares and
// passes the direct-address table <ac_direct> (plan v2, §25.8).

use crate::pf::{PfInput, PfError};
use std::ffi::CString;

fn split_csv(s: &str) -> Vec<String> {
    if s.trim().is_empty() {
        return Vec::new();
    }
    s.split(',')
        .map(|part| part.trim().to_owned())
        .filter(|part| !part.is_empty())
        .collect()
}

fn read_cstr(p: *const c_char) -> Option<String> {
    if p.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(p).to_str().ok().map(|s| s.to_owned()) }
}

#[no_mangle]
pub extern "C" fn ac_pf_generate(
    physical_if: *const c_char,
    tunnel_if: *const c_char,
    gateway_ips_csv: *const c_char,
    allow_networks_csv: *const c_char,
    dns_servers_csv: *const c_char,
    flags: i32,
) -> *mut c_char {
    let (
        Some(physical_if),
        Some(tunnel_if),
        Some(gateway_ips_csv),
        Some(allow_networks_csv),
        Some(dns_servers_csv),
    ) = (
        read_cstr(physical_if),
        read_cstr(tunnel_if),
        read_cstr(gateway_ips_csv),
        read_cstr(allow_networks_csv),
        read_cstr(dns_servers_csv),
    ) else {
        return std::ptr::null_mut();
    };
    let input = PfInput {
        physical_if,
        tunnel_if,
        gateway_ips: split_csv(&gateway_ips_csv),
        allow_networks: split_csv(&allow_networks_csv),
        allow_direct_egress: flags & 1 != 0,
        allow_dns: flags & 2 != 0,
        dns_servers: split_csv(&dns_servers_csv),
        tunnel_dns_servers: Vec::new(),
        direct_table: flags & 4 != 0,
        strict_dns: flags & 8 != 0,
        block_direct: flags & 16 != 0,
    };
    match crate::pf::generate(&input) {
        Ok(text) => match CString::new(text) {
            Ok(c) => c.into_raw(),
            Err(_) => std::ptr::null_mut(),
        },
        Err(PfError::EmptyInterface)
        | Err(PfError::EmptyGateway)
        | Err(PfError::BadNetwork(_))
        | Err(PfError::BadIp(_)) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "C" fn ac_string_free(s: *mut c_char) {
    if !s.is_null() {
        unsafe {
            drop(CString::from_raw(s));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    #[test]
    fn proxy_probe_answers_json_and_rejects_bad_input() {
        assert!(ac_proxy_probe(std::ptr::null(), std::ptr::null()).is_null());
        let bad = CString::new("socks5 bad host 0").unwrap();
        let rules = CString::new("geoip:cn\nexample.com").unwrap();
        let out = ac_proxy_probe(bad.as_ptr(), rules.as_ptr());
        let text = unsafe { CStr::from_ptr(out).to_str().unwrap().to_owned() };
        ac_string_free(out);
        let json: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(json["level"], "fail");
        assert_eq!(json["site"], "example.com");
        assert_eq!(json["text"], "代理地址无效");
    }

    fn c(s: &str) -> CString {
        CString::new(s).unwrap()
    }

    #[test]
    fn ffi_round_trip() {
        let e = ac_engine_new(0);
        assert!(!e.is_null());
        let app = c("com.example.workapp");
        let dom = c("a.video.example");
        let tgt = c("*.video.example");
        assert_eq!(ac_engine_add_rule(e, 1, tgt.as_ptr(), 1, 1), 0);
        let ip = c("1.2.3.4");
        // Domain rule says direct...
        assert_eq!(
            ac_engine_resolve(e, c("other.app").as_ptr(), dom.as_ptr(), ip.as_ptr()),
            1
        );
        // ...but the LAN hard rule still wins.
        let lan = c("192.168.1.1");
        assert_eq!(
            ac_engine_resolve(e, app.as_ptr(), dom.as_ptr(), lan.as_ptr()),
            1
        );
        // Bad input is rejected, not a crash.
        assert_eq!(
            ac_engine_resolve(
                std::ptr::null_mut(),
                app.as_ptr(),
                dom.as_ptr(),
                ip.as_ptr()
            ),
            -1
        );
        assert_eq!(ac_engine_new(9), std::ptr::null_mut());
        ac_engine_free(e);
    }

    #[test]
    fn ffi_resolve_detail_reason_codes() {
        let e = ac_engine_new(0);
        assert!(!e.is_null());
        let app = c("com.example.app");
        let dom = c("a.video.example");
        let ip = c("1.2.3.4");
        let mut buf = vec![0i8; 64];
        let reason = |buf: &[i8]| unsafe {
            CStr::from_ptr(buf.as_ptr()).to_str().unwrap().to_owned()
        };
        // No rule yet: secure default.
        assert_eq!(
            ac_engine_resolve_detail(
                e,
                app.as_ptr(),
                dom.as_ptr(),
                ip.as_ptr(),
                buf.as_mut_ptr(),
                buf.len()
            ),
            0
        );
        assert_eq!(reason(&buf), "default-secure");
        // Domain rule matches.
        assert_eq!(
            ac_engine_add_rule(e, 1, c("*.video.example").as_ptr(), 1, 1),
            0
        );
        assert_eq!(
            ac_engine_resolve_detail(
                e,
                app.as_ptr(),
                dom.as_ptr(),
                ip.as_ptr(),
                buf.as_mut_ptr(),
                buf.len()
            ),
            1
        );
        assert_eq!(reason(&buf), "domain-rule");
        // LAN hard rule beats the domain rule.
        let lan = c("192.168.1.1");
        assert_eq!(
            ac_engine_resolve_detail(
                e,
                app.as_ptr(),
                dom.as_ptr(),
                lan.as_ptr(),
                buf.as_mut_ptr(),
                buf.len()
            ),
            1
        );
        assert_eq!(reason(&buf), "lan-hard-rule");
        // Same app target on both sides: conflict fails closed to VPN.
        assert_eq!(
            ac_engine_add_rule(e, 0, app.as_ptr(), 0, 1),
            0
        );
        assert_eq!(
            ac_engine_add_rule(e, 0, app.as_ptr(), 1, 1),
            0
        );
        assert_eq!(
            ac_engine_resolve_detail(
                e,
                app.as_ptr(),
                dom.as_ptr(),
                ip.as_ptr(),
                buf.as_mut_ptr(),
                buf.len()
            ),
            0
        );
        assert_eq!(reason(&buf), "app-conflict->vpn");
        // Short buffer truncates the reason but keeps the direction
        // and the NUL terminator.
        let mut small = vec![0i8; 4];
        assert_eq!(
            ac_engine_resolve_detail(
                e,
                app.as_ptr(),
                dom.as_ptr(),
                ip.as_ptr(),
                small.as_mut_ptr(),
                small.len()
            ),
            0
        );
        assert_eq!(reason(&small), "app");
        // Bad input: nothing written, no crash.
        assert_eq!(
            ac_engine_resolve_detail(
                std::ptr::null_mut(),
                app.as_ptr(),
                dom.as_ptr(),
                ip.as_ptr(),
                buf.as_mut_ptr(),
                buf.len()
            ),
            -1
        );
        assert_eq!(
            ac_engine_resolve_detail(
                e,
                app.as_ptr(),
                dom.as_ptr(),
                ip.as_ptr(),
                std::ptr::null_mut(),
                64
            ),
            -1
        );
        assert_eq!(
            ac_engine_resolve_detail(
                e,
                app.as_ptr(),
                dom.as_ptr(),
                ip.as_ptr(),
                buf.as_mut_ptr(),
                0
            ),
            -1
        );
        ac_engine_free(e);
    }

    #[test]
    fn session_abi_full_flow() {
        let h = ac_session_new(42);
        assert!(!h.is_null());
        let mut delay = -1.0f64;
        assert_eq!(ac_session_start(h, &mut delay), 0);
        assert_eq!(ac_session_state(h), 1);
        assert_eq!(ac_session_authenticated(h, &mut delay), 0);
        assert_eq!(ac_session_state(h), 2);
        assert_eq!(ac_session_auth_outcome(h, 0, &mut delay), 0);
        assert_eq!(ac_session_state(h), 4);
        // Drop with a live in-process cookie: reconnect in process.
        assert_eq!(ac_session_drop(h, true, &mut delay), 1);
        assert!(delay > 0.0 && delay < 2.0);
        assert_eq!(ac_session_state(h), 5);
        assert_eq!(ac_session_reconnected(h, &mut delay), 0);
        assert_eq!(ac_session_state(h), 4);
        // User-initiated disconnect tears down.
        assert_eq!(ac_session_manual_disconnect(h, &mut delay), 5);
        assert_eq!(ac_session_state(h), 0);
        ac_session_free(h);
    }

    #[test]
    fn session_abi_approval_and_reject() {
        let h = ac_session_new(7);
        let mut delay = -1.0f64;
        ac_session_start(h, &mut delay);
        ac_session_authenticated(h, &mut delay);
        assert_eq!(ac_session_auth_outcome(h, 1, &mut delay), 3);
        assert!((delay - 120.0).abs() < f64::EPSILON);
        assert_eq!(ac_session_state(h), 3);
        assert_eq!(ac_session_approval_timeout(h, &mut delay), 2);
        assert_eq!(ac_session_state(h), 2);
        assert_eq!(ac_session_auth_outcome(h, 2, &mut delay), 4);
        assert_eq!(ac_session_state(h), 0);
        ac_session_free(h);
    }

    #[test]
    fn session_abi_bad_input() {
        let null = std::ptr::null_mut();
        let mut delay = -1.0f64;
        assert_eq!(ac_session_state(null), -1);
        assert_eq!(ac_session_start(null, &mut delay), 6);
        assert_eq!(ac_session_drop(null, true, &mut delay), 6);
        assert_eq!(ac_session_auth_outcome(null, 0, &mut delay), 6);
        // Null out-param is fine on a legal call.
        let h = ac_session_new(1);
        assert_eq!(ac_session_start(h, std::ptr::null_mut()), 0);
        // Invalid outcome code leaves the driver untouched.
        assert_eq!(ac_session_auth_outcome(h, 9, &mut delay), 6);
        assert_eq!(ac_session_state(h), 1);
        ac_session_free(null);
        ac_session_free(h);
    }

    #[test]
    fn pf_abi_generate_and_free() {
        let dns = c("");
        let phys = c("en0");
        let tun = c("utun5");
        let gw = c("203.0.113.10");
        let allow = c("192.168.0.0/16");
        let out = ac_pf_generate(
            phys.as_ptr(),
            tun.as_ptr(),
            gw.as_ptr(),
            allow.as_ptr(),
            dns.as_ptr(),
            0,
        );
        assert!(!out.is_null());
        let text = unsafe { CStr::from_ptr(out).to_str().unwrap().to_owned() };
        assert!(text.contains("block drop out quick all\n"));
        assert!(text.contains("pass out quick to 203.0.113.10 no state\n"));
        ac_string_free(out);
        // Connected set (nonzero flag) ends with a pass, not a block.
        let out = ac_pf_generate(
            phys.as_ptr(),
            tun.as_ptr(),
            gw.as_ptr(),
            allow.as_ptr(),
            dns.as_ptr(),
            1,
        );
        assert!(!out.is_null());
        let text = unsafe { CStr::from_ptr(out).to_str().unwrap().to_owned() };
        assert!(text.ends_with("pass out quick on en0 all no state\n"));
        ac_string_free(out);
        // Bad input yields null, never a crash.
        assert!(ac_pf_generate(
            std::ptr::null(),
            tun.as_ptr(),
            gw.as_ptr(),
            allow.as_ptr(),
            dns.as_ptr(),
            0
        )
        .is_null());
        let empty_gw = c("");
        assert!(ac_pf_generate(
            phys.as_ptr(),
            tun.as_ptr(),
            empty_gw.as_ptr(),
            allow.as_ptr(),
            dns.as_ptr(),
            0
        )
        .is_null());
        let bad_net = c("10.0.0.0/33");
        assert!(ac_pf_generate(
            phys.as_ptr(),
            tun.as_ptr(),
            gw.as_ptr(),
            bad_net.as_ptr(),
            dns.as_ptr(),
            0
        )
        .is_null());
        // Split mode (§25.8): DNS servers and the direct table.
        let servers = c("192.168.1.1");
        let out = ac_pf_generate(
            phys.as_ptr(),
            tun.as_ptr(),
            gw.as_ptr(),
            allow.as_ptr(),
            servers.as_ptr(),
            4,
        );
        assert!(!out.is_null());
        let text = unsafe { CStr::from_ptr(out).to_str().unwrap().to_owned() };
        assert!(text.contains("table <ac_direct> persist\n"));
        assert!(text.contains("to 192.168.1.1 port 53 user root no state\n"));
        ac_string_free(out);
        ac_string_free(std::ptr::null_mut());
    }
}

// MARK: - DNS forwarder (DESIGN.md §26.4, §32.6)

use crate::dns_forwarder::{self, Forwarder, Upstreams};
use std::ffi::c_void;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

/// Called with the list entry and the comma-separated IPv4 addresses of
/// a direct answer; must return only once they are routed direct.
pub type AcDnsDirect = extern "C" fn(ctx: *mut c_void, entry: *const c_char, ips: *const c_char);
/// Called once when nothing can call `AcDnsDirect` any more.
pub type AcDnsRelease = extern "C" fn(ctx: *mut c_void);

struct HookContext {
    ctx: *mut c_void,
    direct: AcDnsDirect,
    release: Option<AcDnsRelease>,
}
// The Swift side's context is a retained object it only reads behind its
// own synchronisation; Rust just hands the pointer back.
unsafe impl Send for HookContext {}
unsafe impl Sync for HookContext {}
impl Drop for HookContext {
    fn drop(&mut self) {
        if let Some(release) = self.release {
            release(self.ctx);
        }
    }
}

fn c_str(p: *const c_char) -> Option<String> {
    if p.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(p) }.to_str().ok().map(str::to_string)
}

fn c_list(p: *const c_char, separator: char) -> Vec<String> {
    c_str(p)
        .map(|s| s.split(separator).map(str::trim).filter(|x| !x.is_empty()).map(str::to_string).collect())
        .unwrap_or_default()
}

/// A forwarder listening on `listen`:`port` once started. `direct` may be
/// null (no hook); `release` (may be null) runs when the handle is freed
/// and the last query in flight has finished. Null on bad input.
#[no_mangle]
pub extern "C" fn ac_dns_new(
    listen: *const c_char,
    port: u32,
    upstream_port: u32,
    timeout_ms: u32,
    direct: Option<AcDnsDirect>,
    release: Option<AcDnsRelease>,
    ctx: *mut c_void,
) -> *mut Forwarder {
    // 32-bit at the Swift boundary (DESIGN.md §79.5).
    let port = port as u16;
    let upstream_port = upstream_port as u16;
    let Some(address) = c_str(listen).and_then(|s| s.parse::<Ipv4Addr>().ok()) else {
        return std::ptr::null_mut();
    };
    let hook = direct.map(|direct| {
        let context = HookContext { ctx, direct, release };
        Box::new(move |entry: &str, ips: &[Ipv4Addr]| {
            // The whole context, not just its fields (edition-2021
            // closures would capture the raw pointer alone).
            let context = &context;
            let entry = CString::new(entry).unwrap_or_default();
            let ips = ips.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(",");
            let ips = CString::new(ips).unwrap_or_default();
            (context.direct)(context.ctx, entry.as_ptr(), ips.as_ptr());
        }) as dns_forwarder::DirectHook
    });
    let upstreams = Upstreams { tunnel: Vec::new(), local: Vec::new(), physical_if: None, tunnel_if: None };
    Box::into_raw(Box::new(Forwarder::new(
        SocketAddrV4::new(address, port),
        upstream_port,
        Duration::from_millis(timeout_ms as u64),
        Vec::new(),
        upstreams,
        hook,
    )))
}

/// 0 = listening; otherwise the errno (e.g. EADDRINUSE: port 53 taken).
#[no_mangle]
pub extern "C" fn ac_dns_start(f: *const Forwarder) -> c_int {
    let Some(f) = (unsafe { f.as_ref() }) else { return -1 };
    match f.start() {
        Ok(()) => 0,
        Err(e) => e.raw_os_error().unwrap_or(-1),
    }
}

/// Stops listening; the port is free on return.
#[no_mangle]
pub extern "C" fn ac_dns_stop(f: *const Forwarder) {
    if let Some(f) = unsafe { f.as_ref() } {
        f.stop();
    }
}

#[no_mangle]
pub extern "C" fn ac_dns_free(f: *mut Forwarder) {
    if !f.is_null() {
        unsafe { drop(Box::from_raw(f)) };
    }
}

/// The expanded direct list, one rule per line.
#[no_mangle]
pub extern "C" fn ac_dns_set_rules(f: *const Forwarder, rules: *const c_char) {
    if let Some(f) = unsafe { f.as_ref() } {
        f.set_rules(&c_list(rules, '\n'));
    }
}

/// Comma-separated servers ("a.b.c.d" or "a.b.c.d:port"); `physical_if`
/// may be null or empty in the loopback harness. `tunnel_if` is required
/// for VPN queries; missing/invalid never falls back to an unbound socket.
#[no_mangle]
pub extern "C" fn ac_dns_set_upstreams(
    f: *const Forwarder,
    tunnel: *const c_char,
    local: *const c_char,
    physical_if: *const c_char,
    tunnel_if: *const c_char,
) {
    if let Some(f) = unsafe { f.as_ref() } {
        f.set_upstreams(Upstreams {
            tunnel: c_list(tunnel, ','),
            local: c_list(local, ','),
            physical_if: c_str(physical_if).filter(|s| !s.is_empty()),
            tunnel_if: c_str(tunnel_if).filter(|s| !s.is_empty()),
        });
    }
}

/// The name last answered with this address (free with ac_string_free),
/// or null.
#[no_mangle]
pub extern "C" fn ac_dns_name_for(f: *const Forwarder, ip: *const c_char) -> *mut c_char {
    let Some(f) = (unsafe { f.as_ref() }) else { return std::ptr::null_mut() };
    let Some(ip) = c_str(ip).and_then(|s| s.parse::<Ipv4Addr>().ok()) else { return std::ptr::null_mut() };
    f.name_for(ip)
        .and_then(|n| CString::new(n).ok())
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

// MARK: - Certificate relay (DESIGN.md §32.7)

use crate::relay::{self, Stream};

/// One relay log line (the App writes relay.log).
pub type AcRelayLog = extern "C" fn(line: *const c_char);

/// The plaintext side of relayed connection `pair` to `gateway_ip`.
/// Null on a bad address. Used from one queue at a time.
#[no_mangle]
pub extern "C" fn ac_relay_stream_new(pair: u32, gateway_ip: *const c_char, log: Option<AcRelayLog>) -> *mut Stream {
    let Some(gateway) = c_str(gateway_ip).and_then(|s| s.parse::<Ipv4Addr>().ok()) else {
        return std::ptr::null_mut();
    };
    // No callback: the relay log itself (crate::relay_log).
    let log: relay::Log = match log {
        Some(f) => std::sync::Arc::new(move |line: &str| {
            if let Ok(c) = CString::new(line) {
                f(c.as_ptr());
            }
        }),
        None => std::sync::Arc::new(crate::relay_log::write),
    };
    Box::into_raw(Box::new(Stream::new(pair, gateway, Some(log))))
}

/// The gateway connection's local IPv4 and/or interface name (either may
/// be null): the DTLS channel leaves through the same interface.
#[no_mangle]
pub extern "C" fn ac_relay_stream_set_path(s: *mut Stream, local_ip: *const c_char, interface: *const c_char) {
    if let Some(s) = unsafe { s.as_mut() } {
        s.set_path(c_str(local_ip).as_deref(), c_str(interface).as_deref());
    }
}

#[no_mangle]
pub extern "C" fn ac_relay_handshake_uses_old_route(interfaces: *const c_char, gateways: *const c_char,
                                                   new_interfaces: *const c_char, new_gateways: *const c_char) -> bool {
    relay::handshake_uses_old_route(
        c_str(interfaces).as_deref().unwrap_or_default(), c_str(gateways).as_deref().unwrap_or_default(),
        c_str(new_interfaces).as_deref().unwrap_or_default(), c_str(new_gateways).as_deref().unwrap_or_default(),
    )
}

/// One read from openconnect (`from_client`) or the gateway. Returns the
/// number of chunks to send, each as its own write (read them with
/// ac_relay_stream_batch before the next feed in the same direction);
/// -1 = not CSTP / bad request, -2 = oversized.
#[no_mangle]
pub extern "C" fn ac_relay_stream_feed(s: *mut Stream, from_client: u32, data: *const u8, len: usize) -> c_int {
    // 32-bit at the Swift boundary (DESIGN.md §79.5).
    let from_client = from_client != 0;
    let Some(s) = (unsafe { s.as_mut() }) else { return -1 };
    let bytes = if data.is_null() || len == 0 { &[][..] } else { unsafe { std::slice::from_raw_parts(data, len) } };
    match s.feed(bytes, from_client) {
        Ok(n) => n as c_int,
        Err(relay::FramingError::Invalid) => -1,
        Err(relay::FramingError::Oversized) => -2,
    }
}

/// Chunk `index` of the last feed in that direction; its length, with
/// `*data` pointing at bytes owned by the stream.
#[no_mangle]
pub extern "C" fn ac_relay_stream_chunk(s: *const Stream, from_client: u32, index: usize, data: *mut *const u8) -> usize {
    // 32-bit at the Swift boundary (DESIGN.md §79.5).
    let from_client = from_client != 0;
    let Some(s) = (unsafe { s.as_ref() }) else { return 0 };
    let chunks = &s.out[if from_client { 0 } else { 1 }];
    if index >= chunks.len() || data.is_null() {
        return 0;
    }
    let chunk = chunks.get(index);
    unsafe { *data = chunk.as_ptr() };
    chunk.len()
}

/// Borrow the previous read as one byte buffer until the next feed in this direction.
#[no_mangle]
pub extern "C" fn ac_relay_stream_batch(s: *const Stream, from_client: u32, data: *mut *const u8) -> usize {
    let (Some(s), Some(data)) = (unsafe { s.as_ref() }, unsafe { data.as_mut() }) else { return 0 };
    let bytes = s.out[usize::from(from_client == 0)].batch();
    *data = bytes.as_ptr();
    bytes.len()
}

/// True once the CONNECT was answered 200 (whole CSTP packets since).
#[no_mangle]
pub extern "C" fn ac_relay_stream_in_tunnel(s: *const Stream) -> bool {
    unsafe { s.as_ref() }.is_some_and(Stream::in_tunnel)
}

/// Stops the DTLS channel; the counters for the close line (free with
/// ac_string_free).
#[no_mangle]
pub extern "C" fn ac_relay_datagram_flow(s: *const Stream) -> *mut c_char {
    unsafe { s.as_ref() }.and_then(Stream::datagram_flow)
        .and_then(|f| serde_json::to_string(f).ok()).and_then(|s| CString::new(s).ok())
        .map_or(std::ptr::null_mut(), CString::into_raw)
}

#[no_mangle]
pub extern "C" fn ac_relay_stream_close(s: *mut Stream) -> *mut c_char {
    let Some(s) = (unsafe { s.as_mut() }) else { return std::ptr::null_mut() };
    CString::new(s.close()).map(CString::into_raw).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "C" fn ac_relay_stream_free(s: *mut Stream) {
    if !s.is_null() {
        unsafe { drop(Box::from_raw(s)) };
    }
}

/// The gateway address for this session (§30.6) from comma-separated
/// `addresses`; `prefer` / `avoid` may be null. Null when none.
#[no_mangle]
pub extern "C" fn ac_relay_pick(addresses: *const c_char, prefer: *const c_char, avoid: *const c_char) -> *mut c_char {
    let list = c_list(addresses, ',');
    let (prefer, avoid) = (c_str(prefer), c_str(avoid));
    relay::pick(&list, prefer.as_deref(), avoid.as_deref())
        .and_then(|a| CString::new(a.as_str()).ok())
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

// MARK: - Connections page (DESIGN.md §28.7, §32.9)

/// The live connections as a ConnectionRow JSON array (free with
/// ac_string_free). Lists are comma-separated; `names` (may be null) is
/// the split's DNS forwarder, for the names addresses were looked up under.
#[no_mangle]
pub extern "C" fn ac_connections_json(
    gateway_ips: *const c_char,
    direct_addresses: *const c_char,
    direct_networks: *const c_char,
    names: *const Forwarder,
) -> *mut c_char {
    let context = crate::connections::Context {
        gateway_ips: c_list(gateway_ips, ','),
        direct_addresses: c_list(direct_addresses, ','),
        direct_networks: c_list(direct_networks, ','),
        names: unsafe { names.as_ref() },
        proxy: None,
    };
    let json = crate::connections::to_json(&crate::connections::list(&context));
    CString::new(json).map(CString::into_raw).unwrap_or(std::ptr::null_mut())
}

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

/// The interface the kernel routes `ip` through, or null.
#[no_mangle]
pub extern "C" fn ac_route_interface(ip: *const c_char) -> *mut c_char {
    c_str(ip)
        .and_then(|ip| crate::connections::route_interface(&ip))
        .and_then(|name| CString::new(name).ok())
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

/// One line into the relay log (relay.log, bounded; §32.9).
#[no_mangle]
pub extern "C" fn ac_relay_log(line: *const c_char) {
    if let Some(line) = c_str(line) {
        crate::relay_log::write(&line);
    }
}

// MARK: - Direct routes journal (DESIGN.md §26.5, §32.10)

use crate::direct_routes::{self, DirectRoutes};

fn csv_out(items: &[String]) -> *mut c_char {
    CString::new(items.join(",")).map(CString::into_raw).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "C" fn ac_routes_new(journal: *const c_char, boot: *const c_char, no_routes: u32) -> *mut DirectRoutes {
    // 32-bit at the Swift boundary (DESIGN.md §79.5).
    let no_routes = no_routes != 0;
    let Some(journal) = c_str(journal) else { return std::ptr::null_mut() };
    Box::into_raw(Box::new(DirectRoutes::new(journal.into(), c_str(boot).unwrap_or_default(), no_routes)))
}

#[no_mangle]
pub extern "C" fn ac_routes_free(r: *mut DirectRoutes) {
    if !r.is_null() {
        unsafe { drop(Box::from_raw(r)) };
    }
}

#[no_mangle]
pub extern "C" fn ac_routes_add(r: *const DirectRoutes, entries: *const c_char, gateway: *const c_char) {
    if let (Some(r), Some(gw)) = (unsafe { r.as_ref() }, c_str(gateway)) {
        r.add(&c_list(entries, ','), &gw);
    }
}

#[no_mangle]
pub extern "C" fn ac_routes_repoint(r: *const DirectRoutes, gateway: *const c_char) {
    if let (Some(r), Some(gw)) = (unsafe { r.as_ref() }, c_str(gateway)) {
        r.repoint(&gw);
    }
}

#[no_mangle]
pub extern "C" fn ac_routes_remove(r: *const DirectRoutes, entries: *const c_char) {
    if let Some(r) = unsafe { r.as_ref() } {
        r.remove(&c_list(entries, ','));
    }
}

#[no_mangle]
pub extern "C" fn ac_routes_remove_all(r: *const DirectRoutes) {
    if let Some(r) = unsafe { r.as_ref() } {
        r.remove_all();
    }
}

/// Comma-separated (free with ac_string_free).
#[no_mangle]
pub extern "C" fn ac_routes_addresses(r: *const DirectRoutes) -> *mut c_char {
    let Some(r) = (unsafe { r.as_ref() }) else { return std::ptr::null_mut() };
    csv_out(&r.addresses())
}

/// "none", "dropped" or "removed N" (free with ac_string_free).
#[no_mangle]
pub extern "C" fn ac_routes_undo_at_start(journal: *const c_char, boot: *const c_char, no_routes: u32) -> *mut c_char {
    // 32-bit at the Swift boundary (DESIGN.md §79.5).
    let no_routes = no_routes != 0;
    let Some(journal) = c_str(journal) else { return std::ptr::null_mut() };
    let result = direct_routes::undo_at_start(std::path::Path::new(&journal), c_str(boot).as_deref(), no_routes);
    // The proxied range's route (§69) sits in its own journal beside it.
    if let Some(dir) = std::path::Path::new(&journal).parent() {
        let proxied = crate::split_proxy::tunnel::restore_at_start(&dir.join(crate::oc_engine::PROXY_ROUTES), c_str(boot).as_deref(), no_routes);
        if proxied != "none" { crate::network_guard::log(&format!("proxy route at start: {proxied}")); }
    }
    CString::new(result).map(CString::into_raw).unwrap_or(std::ptr::null_mut())
}

/// The en* networks the Mac sits on, as "first-last" numbers, comma-separated.
#[no_mangle]
pub extern "C" fn ac_routes_attached() -> *mut c_char {
    let list: Vec<String> = direct_routes::attached_networks().iter().map(|(a, b)| format!("{a}-{b}")).collect();
    csv_out(&list)
}

/// `networks` (comma-separated CIDRs) minus those inside an `attached`
/// ("first-last" numbers) network.
#[no_mangle]
pub extern "C" fn ac_routes_networks_to_route(networks: *const c_char, attached: *const c_char) -> *mut c_char {
    let ranges: Vec<(u32, u32)> = c_list(attached, ',')
        .iter()
        .filter_map(|r| r.split_once('-').and_then(|(a, b)| Some((a.parse().ok()?, b.parse().ok()?))))
        .collect();
    csv_out(&direct_routes::networks_to_route(&c_list(networks, ','), &ranges))
}

// MARK: - Cisco engine (DESIGN.md §二十一, §32.11)

use crate::cisco;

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

struct Ctx(*mut c_void, extern "C" fn(*mut c_void));
unsafe impl Send for Ctx {}
unsafe impl Sync for Ctx {}
impl Drop for Ctx {
    fn drop(&mut self) {
        (self.1)(self.0)
    }
}

/// Takes a malloc'd C string, wiping it before it is freed.
fn take_malloced(p: *mut c_char) -> Option<String> {
    if p.is_null() {
        return None;
    }
    let value = unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned();
    unsafe {
        let len = libc::strlen(p);
        std::ptr::write_bytes(p, 0, len);
        libc::free(p as *mut c_void);
    }
    Some(value)
}

fn cstring(s: &str) -> CString {
    CString::new(s.replace('\0', "")).unwrap_or_default()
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

/// Ends the engine's thread once it is idle; `release` runs then.
#[no_mangle]
pub extern "C" fn ac_cisco_free(e: *mut cisco::Engine) {
    if !e.is_null() {
        unsafe { drop(Box::from_raw(e)) };
    }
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

// MARK: - Network gate and Cisco kill switch (DESIGN.md §25.2, §32.12)

use crate::{kill_switch, network_guard};

fn guard() -> Option<std::sync::Arc<network_guard::Guard>> {
    network_guard::shared()
}

fn owned(s: String) -> *mut c_char {
    CString::new(s).map(CString::into_raw).unwrap_or(std::ptr::null_mut())
}

/// Sets up the process's gate once (later calls change nothing).
/// `pfctl` null = no pfctl on this host. `grace_expired` runs on its own
/// thread when a hold outlived its last App.
#[no_mangle]
pub extern "C" fn ac_guard_init(support_dir: *const c_char, boot: *const c_char, grace_ms: u64,
                                pfctl: *const c_char, grace_expired: Option<extern "C" fn()>) {
    let Some(dir) = c_str(support_dir) else { return };
    let g = network_guard::init(network_guard::Settings {
        support_dir: dir.into(),
        boot: c_str(boot).filter(|b| !b.is_empty()),
        grace: Duration::from_millis(grace_ms),
        pfctl: c_str(pfctl).filter(|p| !p.is_empty()),
    });
    if let Some(f) = grace_expired {
        g.set_on_grace_expired(std::sync::Arc::new(move || f()));
    }
}

/// The panel's notice about old connections the pre-login cleanup could
/// not clear (§94.2), as a JSON string value, or null when there is none.
#[no_mangle]
pub extern "C" fn ac_guard_old_state_notice_json() -> *mut c_char {
    guard().and_then(|g| g.old_state_notice())
        .map(|notice| owned(serde_json::Value::String(notice).to_string()))
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "C" fn ac_guard_new_own_holder() -> *mut c_char {
    guard().map(|g| owned(g.new_own_holder())).unwrap_or(std::ptr::null_mut())
}

/// Synchronous protected login using the cached or prepared gateway list.
#[no_mangle]
pub extern "C" fn ac_guard_login(holder: *const c_char, physical: *const c_char,
    gateways: *const c_char, port: u32, cisco: u32, verify: u32) -> *mut c_char {
    // 32-bit at the Swift boundary (DESIGN.md §79.5).
    let port = port as u16;
    let cisco = cisco != 0;
    let verify = verify != 0;
    let (Some(guard), Some(holder)) = (guard(), c_str(holder)) else { return owned("后台服务尚未就绪".into()); };
    let inputs = network_guard::Inputs::login(&c_str(physical).unwrap_or_default(), c_list(gateways, ','), port, cisco);
    let result = guard.install_login(&holder, &inputs).and_then(|()| if verify { guard.verify_login(&holder) } else { Ok(()) });
    result.err().map(owned).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "C" fn ac_guard_arm_login_deadline(holder: *const c_char, physical: *const c_char,
    port: u32, cisco: u32, deadline: u64) -> u64 {
    // 32-bit at the Swift boundary (DESIGN.md §79.5).
    let port = port as u16;
    let cisco = cisco != 0;
    let (Some(guard), Some(holder), Some(physical)) = (guard(), c_str(holder), c_str(physical)) else { return 0; };
    guard.arm_login_deadline(&holder, &physical, port, cisco, deadline)
}

#[no_mangle]
pub extern "C" fn ac_guard_finish_login_deadline(token: u64, gateways: *const c_char) -> *mut c_char {
    let Some(guard) = guard() else { return owned("后台服务尚未就绪".into()); };
    guard.finish_login_deadline(token, c_list(gateways, ',')).err().map(owned).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "C" fn ac_guard_login_deadline_status(token: u64) -> i32 {
    guard().map_or(network_guard::LoginDeadlineStatus::Stale, |g| g.login_deadline_status(token)) as i32
}

#[no_mangle]
pub extern "C" fn ac_guard_login_deadline_error(token: u64) -> *mut c_char {
    guard().and_then(|g| g.login_deadline_error(token)).map(owned).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "C" fn ac_guard_has_pending_login_deadline() -> bool {
    guard().is_some_and(|g| g.has_pending_login_deadline())
}

#[no_mangle]
pub extern "C" fn ac_guard_cancel_login_deadline(token: u64) {
    if let Some(guard) = guard() { guard.cancel_login_deadline(token); }
}

/// `inputs` is the Inputs JSON. Null = applied (or stale holder); else
/// the panel's red pf line.
#[no_mangle]
pub extern "C" fn ac_guard_apply(holder: *const c_char, connected: u32, inputs: *const c_char) -> *mut c_char {
    // 32-bit at the Swift boundary (DESIGN.md §79.5).
    let connected = connected != 0;
    let (Some(g), Some(holder)) = (guard(), c_str(holder)) else { return owned("pf 兜底未生效".into()) };
    let Some(inputs) = c_str(inputs).and_then(|j| serde_json::from_str::<network_guard::Inputs>(&j).ok()) else {
        return owned("pf 兜底未生效：规则生成被拒".into());
    };
    g.apply(&holder, connected, &inputs).map(owned).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "C" fn ac_guard_release(holder: *const c_char, reason: *const c_char) {
    if let Some(g) = guard() {
        g.release(c_str(holder).as_deref(), &c_str(reason).unwrap_or_else(|| "user".into()));
    }
}

#[no_mangle]
pub extern "C" fn ac_guard_is_holding() -> bool {
    guard().is_some_and(|g| g.is_holding())
}

/// {"holder":..,"inputs":{..}} or null.
#[no_mangle]
pub extern "C" fn ac_guard_held() -> *mut c_char {
    guard()
        .and_then(|g| g.held())
        .and_then(|(holder, inputs)| serde_json::to_string(&serde_json::json!({"holder": holder, "inputs": inputs})).ok())
        .map(owned)
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "C" fn ac_guard_holder() -> *mut c_char {
    guard().and_then(|g| g.holder()).map(owned).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "C" fn ac_guard_supersede_own_holders() {
    if let Some(g) = guard() {
        g.supersede_own_holders();
    }
}

#[no_mangle]
pub extern "C" fn ac_guard_update_held_allow_networks(networks: *const c_char) {
    if let Some(g) = guard() {
        g.update_held_allow_networks(&c_list(networks, ','));
    }
}

#[no_mangle]
pub extern "C" fn ac_guard_add_direct(ips: *const c_char) -> bool {
    guard().is_some_and(|g| g.add_direct(&c_list(ips, ',')))
}

#[no_mangle]
pub extern "C" fn ac_guard_remove_direct(ips: *const c_char) {
    if let Some(g) = guard() {
        g.remove_direct(&c_list(ips, ','));
    }
}

#[no_mangle]
pub extern "C" fn ac_guard_flush_direct() {
    if let Some(g) = guard() {
        g.flush_direct();
    }
}

#[no_mangle]
pub extern "C" fn ac_guard_direct_addresses() -> *mut c_char {
    guard().map(|g| owned(g.direct_addresses().join(","))).unwrap_or(std::ptr::null_mut())
}

/// {"reason":..,"at":"<ISO 8601>"} or null.
#[no_mangle]
pub extern "C" fn ac_guard_last_release() -> *mut c_char {
    guard()
        .and_then(|g| g.last_release())
        .and_then(|r| serde_json::to_string(&r).ok())
        .map(owned)
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "C" fn ac_guard_owner_attached() {
    if let Some(g) = guard() {
        g.owner_attached();
    }
}

#[no_mangle]
pub extern "C" fn ac_guard_owner_lost(session_active: u32) {
    // 32-bit at the Swift boundary (DESIGN.md §79.5).
    let session_active = session_active != 0;
    if let Some(g) = guard() {
        g.owner_lost(session_active);
    }
}

#[no_mangle]
pub extern "C" fn ac_guard_adopt_at_start() {
    if let Some(g) = guard() {
        g.adopt_at_start();
    }
}

/// The anchor text for a set (Inputs JSON), or null when refused.
#[no_mangle]
pub extern "C" fn ac_guard_text(connected: u32, inputs: *const c_char) -> *mut c_char {
    // 32-bit at the Swift boundary (DESIGN.md §79.5).
    let connected = connected != 0;
    c_str(inputs)
        .and_then(|j| serde_json::from_str::<network_guard::Inputs>(&j).ok())
        .and_then(|i| network_guard::text(connected, &i))
        .map(owned)
        .unwrap_or(std::ptr::null_mut())
}

fn kill_switch() -> Option<std::sync::Arc<kill_switch::KillSwitch>> {
    guard().map(kill_switch::shared)
}

/// The Cisco kill switch: mode 0 off, 1 connected, 2 blocking. Empty
/// string = applied; else the panel's red pf line.
#[no_mangle]
pub extern "C" fn ac_ks_set(mode: c_int, tunnel_if: *const c_char, gateways: *const c_char, ok: *mut bool) -> *mut c_char {
    let Some(ks) = kill_switch() else { return owned("pf 兜底未生效".into()) };
    let tunnel = c_str(tunnel_if).unwrap_or_default();
    let (applied, message) = ks.set(mode, &tunnel, &c_list(gateways, ','));
    // The App still reports the real tunnel when its guard is disabled.
    crate::reroute::cisco_path(&tunnel);
    if !ok.is_null() {
        unsafe { *ok = applied };
    }
    owned(message)
}

#[no_mangle]
pub extern "C" fn ac_reroute_enable(uid: u32) {
    crate::reroute::enable_for_user(uid);
}

#[no_mangle]
pub extern "C" fn ac_reroute_drop_protection_changed() {
    crate::reroute::request(crate::reroute::DROP_PROTECTION);
}

#[no_mangle]
pub extern "C" fn ac_reroute_status() -> *mut c_char {
    owned(serde_json::json!({ "reroute": crate::reroute::status_value() }).to_string())
}

#[no_mangle]
pub extern "C" fn ac_ks_refresh_allow_networks() {
    if let Some(ks) = kill_switch() {
        ks.refresh_allow_networks();
    }
}

#[no_mangle]
pub extern "C" fn ac_ks_is_off() -> bool {
    kill_switch().map_or(true, |k| k.is_off())
}

/// "tunnel|gw,gw|physical" while armed, else null.
#[no_mangle]
pub extern "C" fn ac_ks_snapshot() -> *mut c_char {
    kill_switch()
        .and_then(|k| k.snapshot())
        .map(|(t, g, p)| owned(format!("{}|{}|{}", t, g.join(","), p)))
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "C" fn ac_ks_disarm() {
    if let Some(k) = kill_switch() {
        k.disarm();
    }
    crate::reroute::cisco_path("");
}

// MARK: - openconnect engine (DESIGN.md §32.13)

use crate::oc_engine;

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
pub extern "C" fn ac_egress_config_valid(json: *const c_char) -> bool {
    c_str(json).filter(|s| s.len() <= 524_288)
        .and_then(|s| serde_json::from_str::<crate::egress_control::EgressConfig>(&s).ok())
        .is_some_and(|cfg| cfg.valid())
}

#[no_mangle]
pub extern "C" fn ac_route_dns_valid(json: *const c_char, tunnel: u32) -> u32 {
    let Some(json) = c_str(json).filter(|json| json.len() <= 32_768) else { return 0 };
    u32::from(if tunnel == 1 {
        serde_json::from_str::<crate::rule_dns::TunnelConfig>(&json).is_ok_and(|config| config.valid())
    } else {
        serde_json::from_str::<crate::rule_dns::Config>(&json).is_ok_and(|config| config.valid())
    })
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
pub extern "C" fn ac_oc_connections_json(e: *const oc_engine::Engine, fallback_gateways: *const c_char) -> *mut c_char {
    let fallback = c_list(fallback_gateways, ',');
    let json = match unsafe { e.as_ref() } {
        Some(e) => e.connections_json(&fallback),
        None => crate::connections::to_json(&crate::connections::list(&crate::connections::Context {
            gateway_ips: fallback,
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
pub extern "C" fn ac_route_owner_command(support: *const c_char, boot: *const c_char,
    action: *const c_char, args: *const c_char) -> *mut c_char {
    let (Some(dir), Some(boot), Some(action), Some(args)) = (c_str(support), c_str(boot), c_str(action), c_str(args))
        else { return std::ptr::null_mut() };
    crate::route_owner::command(std::path::Path::new(&dir), &boot, &action, &args)
        .map_or(std::ptr::null_mut(), owned)
}

#[no_mangle]
pub extern "C" fn ac_oc_local_network_held(support: *const c_char) -> bool {
    c_str(support).is_some_and(|d| oc_engine::local_network_held(std::path::Path::new(&d)))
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
pub extern "C" fn ac_oc_restore_without_engine(reason: *const c_char, support: *const c_char,
                                                   boot: *const c_char, test_active: u32, proxy_only_active: u32) {
    // 32-bit at the Swift boundary (DESIGN.md §79.5).
    let test_active = test_active != 0;
    if let (Some(reason), Some(dir)) = (c_str(reason), c_str(support)) {
        oc_engine::restore_without_engine(&reason, std::path::Path::new(&dir), c_str(boot).as_deref(), test_active, proxy_only_active != 0);
    }
}

// ---- Update check (DESIGN.md §三十三) ----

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


/// SystemConfiguration notifications are facts, not Swift decisions.
#[no_mangle]
pub extern "C" fn ac_oc_network_changed(engine: *const crate::oc_engine::Engine) {
    if let Some(engine) = unsafe { engine.as_ref() } { engine.network_changed(); }
}


/// Existing leak-check RPC uses this read-only Rust implementation.
#[no_mangle]
pub extern "C" fn ac_lan_network_check() -> *mut c_char {
    owned(serde_json::to_string(&crate::network_check::run_lan()).unwrap_or_default())
}

#[no_mangle]
pub extern "C" fn ac_cisco_network_check() -> *mut c_char {
    let guard = crate::network_guard::shared();
    let snapshot = || guard.as_ref().and_then(|g| g.held())
        .filter(|(holder, _)| holder == crate::network_guard::CISCO_HOLDER);
    let before = snapshot();
    let expected = before.as_ref().map(|(_, i)| crate::network_check::cisco_expected(i)).unwrap_or_default();
    let mut rows = crate::network_check::run_cisco(&expected);
    if before != snapshot() { rows = crate::network_check::changed(); }
    owned(serde_json::to_string(&rows).unwrap_or_else(|_| "[]".into()))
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

#[no_mangle]
pub extern "C" fn ac_gateway_literal(host:*const c_char)->*mut c_char {
    c_str(host).and_then(|host|host.parse::<Ipv4Addr>().ok()).map(|ip|owned(ip.to_string())).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "C" fn ac_gateway_system_bootstrap(held:i32)->bool {
    crate::dns_forwarder::gateway_system_bootstrap(match held {0=>Some(false),1=>Some(true),_=>None})
}

#[no_mangle]
pub extern "C" fn ac_gateway_context() -> *mut c_char {
    crate::network_guard::shared().and_then(|guard|guard.bootstrap_context())
        .and_then(|context|serde_json::to_string(&context).ok()).map(owned).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "C" fn ac_resolve_gateway(permit: *const crate::dns_forwarder::GatewayPermit, host: *const c_char, servers: *const c_char, interface: *const c_char) -> *mut c_char {
    let Some(permit)=(unsafe {permit.as_ref()}) else {return CString::new("").unwrap().into_raw()};
    if !permit.active() {return CString::new("").unwrap().into_raw();}
    let values = match (c_str(host), c_str(interface)) {
        (Some(host), Some(interface)) => {
            let servers = c_list(servers, ',');
            if crate::network_guard::shared().is_some_and(|g| !g.refresh_bootstrap_dns(&interface, &servers)) { vec![] }
            else { crate::dns_forwarder::resolve_gateway_with(permit, &host, &servers, &interface) }
        },
        _ => vec![],
    };
    CString::new(values.join(",")).map(CString::into_raw).unwrap_or(std::ptr::null_mut())
}


#[no_mangle]
pub extern "C" fn ac_gateway_claim() -> *mut crate::dns_forwarder::GatewayPermit {
    crate::dns_forwarder::GatewayPermit::claim().map(|p|Box::into_raw(Box::new(p))).unwrap_or(std::ptr::null_mut())
}
#[no_mangle]
pub extern "C" fn ac_gateway_active(p: *const crate::dns_forwarder::GatewayPermit) -> bool {
    unsafe {p.as_ref()}.is_some_and(|p|p.active())
}
#[no_mangle]
pub extern "C" fn ac_gateway_free(p: *mut crate::dns_forwarder::GatewayPermit) {
    if !p.is_null() {unsafe {drop(Box::from_raw(p));}}
}
#[no_mangle]
pub extern "C" fn ac_dhcp_dns(bytes: *const u8, count: usize) -> *mut c_char {
    if bytes.is_null() || count>1024 {return CString::new("").unwrap().into_raw();}
    let values=crate::dns_forwarder::dhcp_dns(unsafe{std::slice::from_raw_parts(bytes,count)});
    CString::new(values.join(",")).unwrap().into_raw()
}

/// Private descriptors are marked close-on-exec before publication to Swift.
/// kind 0 = pipe, 1 = anonymous duplex settings channel. Caller owns both FDs.
#[no_mangle]
pub extern "C" fn ac_private_fd_pair(kind:i32,out:*mut i32,count:usize)->bool {
    use std::os::fd::{OwnedFd,IntoRawFd};
    if out.is_null()||count<2{return false;}
    let pair:std::io::Result<(OwnedFd,OwnedFd)>=match kind {
        0=>crate::child_io::pipe(),
        1=>crate::child_io::unix_pair().map(|(a,b)|(a.into(),b.into())),
        _=>return false,
    };
    let Ok((a,b))=pair else {return false;};
    unsafe{out.write(a.into_raw_fd());out.add(1).write(b.into_raw_fd());}
    true
}
#[no_mangle]
pub extern "C" fn ac_private_fd_duplicate(fd:i32)->i32 {
    use std::os::fd::IntoRawFd;
    crate::child_io::duplicate(fd).map(IntoRawFd::into_raw_fd).unwrap_or(-1)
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

/// Loopback-only compatibility notice probe, never a VPN DNS fallback.
#[no_mangle]
pub extern "C" fn ac_loopback_dns_busy(port: u32,timeout_milliseconds:u32)->bool {
    // 32-bit at the Swift boundary (DESIGN.md §79.5).
    let port = port as u16;
    crate::dns_forwarder::loopback_dns_busy(port,std::time::Duration::from_millis(timeout_milliseconds.min(500) as u64))
}


#[no_mangle]
pub extern "C" fn ac_login_direct_route() -> bool {
    crate::connections::default_route_interface().is_some_and(|name| name.starts_with("en"))
}


#[no_mangle]
pub extern "C" fn ac_oc_certificate_rejected(engine: *const oc_engine::Engine) -> bool {
    ac_oc_record_gateway_rejection(engine, 0)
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

// MARK: - Proxies with Cisco off (§69.20, §71)

/// The proxy-only session behind an opaque handle.
pub struct ProxyOnlyHandle(std::sync::Mutex<crate::proxy_only::ProxyOnly>);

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
pub extern "C" fn ac_proxy_only_start(rules: *const c_char, network: *const c_char, support: *const c_char,
                                      boot: *const c_char, no_routes: bool, error: *mut *mut c_char) -> *mut ProxyOnlyHandle {
    ac_proxy_only_start_with_egress(rules, network, std::ptr::null(), support, boot, u32::from(no_routes), error)
}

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
pub extern "C" fn ac_proxy_only_stop(handle: *mut ProxyOnlyHandle) {
    ac_proxy_only_stop_handover(handle, 0);
}

#[no_mangle]
pub extern "C" fn ac_proxy_only_stop_handover(handle: *mut ProxyOnlyHandle, handover: u32) {
    // 32-bit at the Swift boundary (DESIGN.md §79.5).
    let handover = handover != 0;
    if handle.is_null() { return; }
    let handle = unsafe { Box::from_raw(handle) };
    handle.0.lock().unwrap().stop_with_handover(handover);
}

// MARK: - Hysteria2 managed proxy (§七十)

/// Parses a `hysteria2://` or `hy2://` share URI. Returns JSON:
/// `{"ok": true, "uri": {...}}` or `{"ok": false, "error": "..."}`.
/// Free with `ac_string_free`.
#[no_mangle]
pub extern "C" fn ac_hysteria_parse_uri(uri: *const c_char) -> *mut c_char {
    let Some(raw) = c_str(uri) else { return std::ptr::null_mut() };
    let json = match crate::split_proxy::hysteria::parse_uri(&raw) {
        Ok(parsed) => serde_json::json!({ "ok": true, "uri": parsed }),
        Err(msg) => serde_json::json!({ "ok": false, "error": msg }),
    };
    CString::new(json.to_string()).map(CString::into_raw).unwrap_or(std::ptr::null_mut())
}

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
