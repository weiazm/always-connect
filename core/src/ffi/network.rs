//! Network protection, routes, and system descriptors.

use super::{c_list, c_str, owned};
use crate::direct_routes::{self, DirectRoutes};
use crate::pf::{PfError, PfInput};
use crate::{kill_switch, network_guard};
use std::ffi::{c_char, CString};
use std::os::raw::c_int;
use std::time::Duration;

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
    let Some(boot) = c_str(boot).filter(|boot| !boot.is_empty()) else {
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
    let Some(boot) = c_str(boot).filter(|boot| !boot.is_empty()) else {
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
    let Some(boot) = c_str(boot).filter(|boot| !boot.is_empty()) else { return 3 };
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
    c_str(boot).map_or(1, |boot| crate::network_fallback::macos::run(&boot))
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

fn split_csv(s: &str) -> Vec<String> {
    if s.trim().is_empty() {
        return Vec::new();
    }
    s.split(',')
        .map(|part| part.trim().to_owned())
        .filter(|part| !part.is_empty())
        .collect()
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
        c_str(physical_if),
        c_str(tunnel_if),
        c_str(gateway_ips_csv),
        c_str(allow_networks_csv),
        c_str(dns_servers_csv),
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

/// The interface the kernel routes `ip` through, or null.
#[no_mangle]
pub extern "C" fn ac_route_interface(ip: *const c_char) -> *mut c_char {
    c_str(ip)
        .and_then(|ip| crate::connections::route_interface(&ip))
        .and_then(|name| CString::new(name).ok())
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

// MARK: - Direct routes journal (DESIGN.md §26.5, §32.10)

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

// MARK: - Network gate and Cisco kill switch (DESIGN.md §25.2, §32.12)

fn guard() -> Option<std::sync::Arc<network_guard::Guard>> {
    network_guard::shared()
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

#[no_mangle]
pub extern "C" fn ac_guard_is_blocking_own() -> bool {
    guard().is_some_and(|g| g.is_blocking_own())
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
pub extern "C" fn ac_guard_update_login_networks(rules: *const c_char) -> *mut c_char {
    guard().zip(c_str(rules)).and_then(|(g, rules)| g.update_login_networks(&rules))
        .map(owned).unwrap_or(std::ptr::null_mut())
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

#[no_mangle]
pub extern "C" fn ac_route_owner_command(support: *const c_char, boot: *const c_char,
    action: *const c_char, args: *const c_char) -> *mut c_char {
    let (Some(dir), Some(boot), Some(action), Some(args)) = (c_str(support), c_str(boot), c_str(action), c_str(args))
        else { return std::ptr::null_mut() };
    crate::route_owner::command(std::path::Path::new(&dir), &boot, &action, &args)
        .map_or(std::ptr::null_mut(), owned)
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

#[no_mangle]
pub extern "C" fn ac_login_direct_route() -> bool {
    crate::connections::default_route_interface().is_some_and(|name| name.starts_with("en"))
}
