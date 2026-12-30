//! DNS forwarder, gateway bootstrap, and route DNS validation.

use super::{c_list, c_str, owned};
use crate::dns_forwarder::{self, Forwarder, Upstreams};
use std::ffi::{c_char, c_void, CString};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::raw::c_int;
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

#[no_mangle]
pub extern "C" fn ac_route_dns_valid(json: *const c_char, tunnel: u32) -> u32 {
    let Some(json) = c_str(json).filter(|json| json.len() <= 32_768) else { return 0 };
    u32::from(if tunnel == 1 {
        serde_json::from_str::<crate::rule_dns::TunnelConfig>(&json).is_ok_and(|config| config.valid())
    } else {
        serde_json::from_str::<crate::rule_dns::Config>(&json).is_ok_and(|config| config.valid())
    })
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
pub extern "C" fn ac_gateway_lookup_context_locked() -> *mut c_char {
    let value = crate::network_guard::shared()
        .map(|guard| guard.gateway_lookup_context_locked())
        .unwrap_or(crate::network_guard::GatewayLookupContext { blocked: false, context: None });
    serde_json::to_string(&value).ok().map(owned).unwrap_or(std::ptr::null_mut())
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

/// Does a program on this Mac take connections on this port?
#[no_mangle]
pub extern "C" fn ac_loopback_listens(port: u32) -> bool {
    u16::try_from(port).is_ok_and(|port| {
        let address = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port));
        crate::child_io::tcp_connect(&address, std::time::Duration::from_millis(300)).is_ok()
    })
}

/// Loopback-only compatibility notice probe, never a VPN DNS fallback.
#[no_mangle]
pub extern "C" fn ac_loopback_dns_busy(port: u32,timeout_milliseconds:u32)->bool {
    // 32-bit at the Swift boundary (DESIGN.md §79.5).
    let port = port as u16;
    crate::dns_forwarder::loopback_dns_busy(port,std::time::Duration::from_millis(timeout_milliseconds.min(500) as u64))
}
