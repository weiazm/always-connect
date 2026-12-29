//! Bounded, local network evidence. Only the daemon enables collection.

pub(crate) mod store;
#[cfg(target_os = "macos")]
mod system;
pub(crate) mod read;

use std::path::PathBuf;
#[cfg(target_os = "macos")]
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use store::{Limiter, Store};

const MAX_BYTES: usize = 32 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Reason {
    RouterArpFailure,
    AddressConflict,
    AddressDeleted,
    GatewayProbe,
    GatewayUnreachable,
    ProxyUnreachable,
    DnsUnreachable,
    RelayUnreachable,
    AfterRelease,
    UpdateBefore,
    UpdateAfter,
    Manual,
}

impl Reason {
    fn label(self) -> &'static str {
        match self {
            Self::RouterArpFailure => "router-arp-failure",
            Self::AddressConflict => "address-conflict",
            Self::AddressDeleted => "address-deleted",
            Self::GatewayProbe => "gateway-probe",
            Self::GatewayUnreachable => "gateway-unreachable",
            Self::ProxyUnreachable => "proxy-unreachable",
            Self::DnsUnreachable => "dns-unreachable",
            Self::RelayUnreachable => "relay-unreachable",
            Self::AfterRelease => "after-release",
            Self::UpdateBefore => "update-before",
            Self::UpdateAfter => "update-after",
            Self::Manual => "manual",
        }
    }

    fn is_failure(self) -> bool {
        matches!(self, Self::RouterArpFailure | Self::AddressConflict | Self::GatewayProbe |
            Self::GatewayUnreachable | Self::ProxyUnreachable | Self::DnsUnreachable | Self::RelayUnreachable)
    }

    fn detail(self) -> crate::event_history::Detail {
        use crate::event_history::Detail;
        match self {
            Self::RouterArpFailure => Detail::RouterArpFailure,
            Self::AddressConflict => Detail::AddressConflict,
            Self::AddressDeleted => Detail::AddressDeleted,
            Self::GatewayProbe => Detail::GatewayProbe,
            Self::GatewayUnreachable => Detail::GatewayUnreachable,
            Self::ProxyUnreachable => Detail::ProxyUnreachable,
            Self::DnsUnreachable => Detail::DnsUnreachable,
            Self::RelayUnreachable => Detail::RelayUnreachable,
            Self::AfterRelease => Detail::AfterRelease,
            Self::UpdateBefore => Detail::UpdateBefore,
            Self::UpdateAfter => Detail::UpdateAfter,
            Self::Manual => Detail::ManualCapture,
        }
    }
}

pub(super) struct Snapshot {
    at_ms: u64,
    id: String,
    text: String,
}

impl Snapshot {
    fn new(id: String, at_ms: u64, reason: Reason, trigger: Reason, skipped: u64, after_release: bool) -> Self {
        let time = crate::relay_log::stamp(at_ms / 1000);
        Self {
            at_ms,
            text: format!("[snapshot] id={id} reason={}\ntime={time}\ntrigger={}\nskipped={skipped}\nrecent-release={after_release}\n",
                reason.label(), trigger.label()),
            id,
        }
    }

    fn finish(mut self) -> Self {
        let end = format!("[snapshot] end id={}", self.id);
        if self.text.len() + end.len() > MAX_BYTES {
            let truncation = "truncated=true\n";
            let limit = MAX_BYTES.saturating_sub(end.len() + truncation.len());
            let cut = self.text.as_bytes()[..limit].iter().rposition(|byte| *byte == b'\n').map_or(0, |at| at + 1);
            self.text.truncate(cut);
            self.text.push_str(truncation);
        }
        self.text.push_str(&end);
        self
    }
}

struct Runtime {
    support: PathBuf,
    state: Mutex<State>,
}

struct State {
    limiter: Limiter,
    running: bool,
    released_at: Option<std::time::Instant>,
}

static RUNTIME: OnceLock<Runtime> = OnceLock::new();
static ENGINE_STATE: AtomicI32 = AtomicI32::new(-1);

pub(crate) fn engine_state(code: i32) {
    if RUNTIME.get().is_some() { ENGINE_STATE.store(code, Ordering::Relaxed); }
}

/// The router's ARP entry on `interface` exists but is unresolved or marked
/// unreachable: this Mac cannot find its router (§116). A missing entry or
/// an unreadable table is not evidence either way.
#[cfg(target_os = "macos")]
pub(crate) fn router_unresolved(interface: &str, router: std::net::Ipv4Addr) -> bool {
    system::router_unresolved(interface, router)
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn router_unresolved(_interface: &str, _router: std::net::Ipv4Addr) -> bool { false }

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |duration| duration.as_millis() as u64)
}

#[cfg(target_os = "macos")]
fn initialize(support: &Path) -> std::io::Result<()> {
    let store = Store::open(support)?;
    let limiter = store.limiter()?;
    let _ = RUNTIME.set(Runtime {
        support: support.to_owned(),
        state: Mutex::new(State { limiter, running: false, released_at: None }),
    });
    Ok(())
}

pub(crate) fn guard_released() {
    if let Some(runtime) = RUNTIME.get() {
        runtime.state.lock().unwrap().released_at = Some(std::time::Instant::now());
    }
}

pub(crate) fn unreachable(error: &std::io::Error) -> bool {
    matches!(error.raw_os_error(), Some(libc::EHOSTUNREACH | libc::ENETUNREACH))
}

// What this thread asked for: tests have no daemon store to look into.
#[cfg(test)]
thread_local!(pub(crate) static REQUESTED: std::cell::RefCell<Vec<Reason>> = const { std::cell::RefCell::new(Vec::new()) });

pub(crate) fn request(reason: Reason) {
    #[cfg(test)]
    REQUESTED.with_borrow_mut(|requested| requested.push(reason));
    let _ = start(reason);
}

fn start(trigger: Reason) -> Option<std::sync::mpsc::Receiver<Option<Snapshot>>> {
    let runtime = RUNTIME.get()?;
    let at_ms = now_ms();
    let mut state = runtime.state.lock().unwrap();
    if state.running {
        state.limiter.skip();
        return None;
    }
    let after_release = state.released_at.is_some_and(|at| at.elapsed() < Duration::from_secs(60));
    let reason = if after_release && trigger.is_failure() { Reason::AfterRelease } else { trigger };
    let skipped = state.limiter.admit(at_ms, reason)?;
    let (done, completion) = std::sync::mpsc::sync_channel(1);
    let result = std::thread::Builder::new().name("ac-network-snapshot".into()).stack_size(192 * 1024)
        .spawn(move || {
            let result = capture(runtime, at_ms, reason, trigger, skipped, after_release);
            runtime.state.lock().unwrap().running = false;
            let result = result.map_err(|error| {
                crate::network_guard::log(&format!("[snapshot] write-failed errno={}", error.raw_os_error().unwrap_or(0)));
            }).ok();
            let _ = done.send(result);
        });
    if result.is_err() {
        state.limiter.skip();
        return None;
    }
    state.running = true;
    Some(completion)
}

fn capture(runtime: &Runtime, at_ms: u64, reason: Reason, trigger: Reason, skipped: u64, after_release: bool) -> std::io::Result<Snapshot> {
    let store = Store::open(&runtime.support)?;
    let limiter = runtime.state.lock().unwrap().limiter.clone();
    store.update_limiter(&limiter)?;
    let mut snapshot = Snapshot::new(store::random_id()?, at_ms, reason, trigger, skipped, after_release);
    if let Some(attempt) = crate::event_history::attempt() {
        use std::fmt::Write;
        let _ = writeln!(snapshot.text, "attempt={attempt:08x}");
    }
    #[cfg(target_os = "macos")]
    system::collect(&runtime.support, &mut snapshot.text);
    #[cfg(not(target_os = "macos"))]
    snapshot.text.push_str("kernel=unsupported\n");
    let snapshot = snapshot.finish();
    crate::network_guard::log(&snapshot.text);
    store.save(&snapshot)?;
    crate::event_history::record(crate::event_history::Code::NetworkIncident, Some(reason.detail()), None);
    Ok(snapshot)
}

pub(crate) fn observe_error(reason: Reason, error: &std::io::Error) {
    if unreachable(error) { request(reason); }
}

type AddressTarget = (&'static str, std::net::IpAddr);
static TARGETS: Mutex<Vec<AddressTarget>> = Mutex::new(Vec::new());
static VPN_TARGET: Mutex<Option<std::net::IpAddr>> = Mutex::new(None);

pub(crate) fn update_targets(dns: &[String], proxy: &[std::net::Ipv4Addr]) {
    if RUNTIME.get().is_none() { return; }
    let targets = dns.iter().filter_map(|ip| ip.parse().ok()).take(8).map(|ip| ("local-dns", ip))
        .chain(proxy.iter().take(12).map(|ip| ("proxy-server", (*ip).into()))).collect();
    *TARGETS.lock().unwrap() = targets;
}

pub(crate) fn managed_proxy_target(ip: std::net::Ipv4Addr) {
    if RUNTIME.get().is_none() { return; }
    let mut current = TARGETS.lock().unwrap();
    let target = ("proxy-server", ip.into());
    if current.len() < 24 && !current.contains(&target) { current.push(target); }
}

#[cfg(target_os = "macos")]
fn targets() -> Vec<AddressTarget> {
    let mut targets = TARGETS.lock().unwrap().clone();
    if let Some(ip) = *VPN_TARGET.lock().unwrap() { targets.insert(0, ("vpn-gateway", ip)); }
    targets
}

/// True when `dev-helper.sh` left a fresh, owner-private `service-update.pending`
/// marker right before stopping the service for an update (DESIGN §140.1).
/// Without it, SIGTERM is treated as an intentional stop (e.g. Login Items disabled)
/// rather than a brief service swap.
pub(crate) fn service_update_pending(support: &std::path::Path) -> bool {
    let marker = support.join("service-update.pending");
    let Ok(metadata) = marker.symlink_metadata() else { return false };
    use std::os::unix::fs::MetadataExt;
    if !metadata.is_file() || metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o077 != 0 {
        return false;
    }
    metadata.modified().ok().and_then(|at| at.elapsed().ok())
        .is_some_and(|age| age < Duration::from_secs(120))
}

#[cfg(target_os = "macos")]
mod ffi {
    use super::*;
    use std::ffi::{c_char, CStr};

    #[no_mangle]
    pub unsafe extern "C" fn ac_network_snapshot_init(support: *const c_char) {
        if support.is_null() || unsafe { libc::geteuid() } != 0 { return; }
        let Ok(support) = unsafe { CStr::from_ptr(support) }.to_str() else { return };
        if let Err(error) = initialize(Path::new(support)) {
            crate::network_guard::log(&format!("[snapshot] store-unavailable errno={}", error.raw_os_error().unwrap_or(0)));
        }
    }

    #[no_mangle]
    pub extern "C" fn ac_network_snapshot_update(before: u32) {
        let Some(runtime) = RUNTIME.get() else { return };
        let fresh = service_update_pending(&runtime.support);
        if before == 0 {
            let _ = std::fs::remove_file(runtime.support.join("service-update.pending"));
        }
        if !fresh { return; }
        crate::event_history::record(crate::event_history::Code::ServiceReplaced, Some(crate::event_history::Detail::Upgrade), None);
        if before == 0 {
            request(Reason::UpdateAfter);
        } else if let Some(done) = start(Reason::UpdateBefore) {
            let _ = done.recv_timeout(Duration::from_millis(2200));
        }
    }

    #[no_mangle]
    pub extern "C" fn ac_network_snapshot_relay_unreachable(attempt: u32, detail: u32) {
        if attempt == 0 || crate::event_history::attempt() != Some(attempt) { return; }
        let reason = match detail {
            6 => crate::event_history::Detail::HostUnreachable,
            7 => crate::event_history::Detail::NetworkUnreachable,
            _ => return,
        };
        crate::event_history::record(crate::event_history::Code::GatewayUnreachable, Some(reason), None);
        request(Reason::RelayUnreachable);
    }

    #[no_mangle]
    pub unsafe extern "C" fn ac_network_snapshot_gateway(gateway: *const c_char) {
        if gateway.is_null() { return; }
        let gateway = unsafe { CStr::from_ptr(gateway) };
        *VPN_TARGET.lock().unwrap() = gateway.to_str().ok().and_then(|ip| ip.parse().ok());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_and_truncates_on_a_line_boundary_with_a_matching_end_id() {
        let mut snapshot = Snapshot::new("deadbeef".into(), 0, Reason::AfterRelease, Reason::DnsUnreachable, 4, true);
        snapshot.text.push_str(&"route=未经解析\n".repeat(5000));
        let result = snapshot.finish().text;
        assert!(result.starts_with("[snapshot] id=deadbeef reason=after-release\n"));
        assert!(result.contains("trigger=dns-unreachable\nskipped=4\nrecent-release=true"));
        assert!(result.ends_with("truncated=true\n[snapshot] end id=deadbeef"));
        assert!(result.len() <= MAX_BYTES);
    }

    #[test]
    fn service_update_pending_requires_fresh_owner_private_regular_file() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("service-update.pending");
        assert!(!service_update_pending(dir.path()), "absent marker is not an update");

        std::fs::write(&marker, b"").unwrap();
        std::fs::set_permissions(&marker, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(service_update_pending(dir.path()), "fresh owner-private marker marks an update");

        std::fs::set_permissions(&marker, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!service_update_pending(dir.path()), "group/world-readable marker is rejected");

        std::fs::remove_file(&marker).unwrap();
        let real = dir.path().join("real");
        std::fs::write(&real, b"").unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&real, &marker).unwrap();
        assert!(!service_update_pending(dir.path()), "symlink marker is rejected");

        std::fs::remove_file(&marker).unwrap();
        std::fs::write(&marker, b"").unwrap();
        std::fs::set_permissions(&marker, std::fs::Permissions::from_mode(0o600)).unwrap();
        let old = unsafe { libc::time(std::ptr::null_mut()) } - 300;
        let times = [libc::timeval { tv_sec: old, tv_usec: 0 }, libc::timeval { tv_sec: old, tv_usec: 0 }];
        let cpath = std::ffi::CString::new(marker.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::utimes(cpath.as_ptr(), times.as_ptr()) }, 0);
        assert!(!service_update_pending(dir.path()), "stale marker older than 120 s is ignored");
    }
}
