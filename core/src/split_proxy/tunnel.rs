//! Own the proxy TUN and keep its route plan and health in sync.

use super::{Listener, Routing};
use crate::route_owner::{
    self,
    proxy::{self, Plan, LOCAL, PEER, PROBE, PROBE_PORT, PROBE_REPLY},
};
use crate::{
    network_guard, reroute,
    route_watch::{RouteWatch, Wake},
};
use std::io::{self, Read};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const CHECK_INTERVAL: Duration = Duration::from_secs(60);
const CHECK_TIMEOUT: Duration = Duration::from_secs(1);
const MTU: u16 = 1500;
static ACTIVE_NAME: Mutex<Option<String>> = Mutex::new(None);
static ACTIVE_PLAN: RwLock<Option<Arc<Plan>>> = RwLock::new(None);
static STARTUP_PARKING: Mutex<Option<(PathBuf, String)>> = Mutex::new(None);

pub(crate) fn restore_at_start(journal: &Path, boot: Option<&str>, no_routes: bool) -> String {
    let (status, retained) = proxy::restore_at_start(journal, boot, no_routes);
    if retained {
        *STARTUP_PARKING.lock().unwrap() = boot.map(|boot| (journal.into(), boot.into()));
    }
    status
}

pub(crate) fn retire_startup_parking() {
    let parked = STARTUP_PARKING.lock().unwrap().take();
    if let Some((journal, boot)) = parked {
        if proxy::restore(&journal, Some(&boot), false) == "unconfirmed" {
            network_guard::log("proxy TUN: parked-route removal unconfirmed");
        }
    }
}

pub(crate) fn routes_address(address: std::net::Ipv4Addr) -> Option<bool> {
    ACTIVE_PLAN
        .read()
        .unwrap()
        .as_ref()
        .map(|plan| plan.forwards(address))
}

pub(crate) fn active_name() -> Option<String> {
    ACTIVE_NAME.lock().unwrap().clone()
}

fn register(name: Option<String>) -> bool {
    *ACTIVE_NAME.lock().unwrap() = name;
    network_guard::shared().is_none_or(|guard| guard.refresh_proxy_interface())
}

/// The App runs in a separate process from the route owner. Read the
/// reserved point-to-point address pair for its local traffic counters.
pub(crate) fn reported_name() -> Option<String> {
    active_name().or_else(address_pair_name)
}

#[cfg(target_os = "macos")]
fn address_pair_name() -> Option<String> {
    let mut list = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return None;
    }
    let ipv4 = |address: *const libc::sockaddr| {
        if address.is_null() || unsafe { (*address).sa_family } as i32 != libc::AF_INET {
            return None;
        }
        let inet = unsafe { &*address.cast::<libc::sockaddr_in>() };
        Some(std::net::Ipv4Addr::from(inet.sin_addr.s_addr.to_ne_bytes()))
    };
    let mut found = None;
    let mut cursor = list;
    while !cursor.is_null() {
        let iface = unsafe { &*cursor };
        cursor = iface.ifa_next;
        if iface.ifa_flags & libc::IFF_POINTOPOINT as u32 == 0 {
            continue;
        }
        let name = unsafe { std::ffi::CStr::from_ptr(iface.ifa_name) }.to_string_lossy();
        if route_owner::is_tunnel(&name)
            && ipv4(iface.ifa_addr) == Some(LOCAL)
            && ipv4(iface.ifa_dstaddr) == Some(PEER)
        {
            found = Some(name.into_owned());
            break;
        }
    }
    unsafe { libc::freeifaddrs(list) };
    found
}

#[cfg(not(target_os = "macos"))]
fn address_pair_name() -> Option<String> {
    None
}

pub(crate) fn is_proxy_interface(name: &str) -> bool {
    ACTIVE_NAME.lock().unwrap().as_deref() == Some(name)
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Status {
    pub interface: Option<String>,
    pub route_count: usize,
    pub unparked_hosts: usize,
    pub ready: bool,
    pub probe_ok: Option<bool>,
    #[serde(skip)]
    pub routes_confirmed: bool,
}

struct Live {
    name: String,
    listener: Listener,
}

struct State {
    journal: PathBuf,
    boot: String,
    routing: Arc<Routing>,
    live: Option<Live>,
    plan: Arc<Plan>,
    installed_routes: Option<usize>,
    probe_ok: Option<bool>,
    /// The last route sync failure, logged once until it changes.
    sync_error: Option<String>,
    /// Published snapshot read by status callers without touching `state` (§141).
    published: Arc<crate::lock_order::OrderedMutex<Status>>,
}

impl State {
    fn snapshot(&self) -> Status {
        Status {
            interface: self.live.as_ref().map(|live| live.name.clone()),
            route_count: self.installed_routes.unwrap_or(0),
            unparked_hosts: self.plan.unparked_hosts().count(),
            ready: self.installed_routes.is_some() && self.probe_ok != Some(false),
            probe_ok: self.probe_ok,
            routes_confirmed: false,
        }
    }

    fn publish(&self) {
        *self.published.lock().unwrap() = self.snapshot();
    }

    fn probe(&self, cancel: &AtomicBool) -> bool {
        self.live.as_ref().is_some_and(|live| answers(|| probe(&live.name, cancel)))
    }

    fn apply(&mut self) -> bool {
        let started = self.live.is_none();
        if started {
            self.live = match open(self.routing.clone()) {
                Ok(live) => Some(live),
                Err(error) => {
                    if self.probe_ok != Some(false) {
                        network_guard::log(&format!("proxy TUN: {error}"));
                    }
                    self.probe_ok = Some(false);
                    self.installed_routes = None;
                    self.publish();
                    return false;
                }
            };
        }
        let live = self.live.as_ref().expect("interface started");
        *ACTIVE_PLAN.write().unwrap() = Some(self.plan.clone());
        self.installed_routes = match proxy::sync(&self.journal, &self.boot, &live.name, &self.plan) {
            Ok(count) => {
                if self.sync_error.take().is_some() {
                    network_guard::log("proxy TUN: routes confirmed");
                }
                Some(count)
            }
            Err(error) => {
                let error = error.to_string();
                if self.sync_error.as_deref() != Some(error.as_str()) {
                    network_guard::log(&format!("proxy TUN: route sync failed: {error}"));
                    self.sync_error = Some(error);
                }
                None
            }
        };
        if started || self.installed_routes.is_none() {
            self.probe_ok = None;
        }
        self.publish();
        self.installed_routes.is_some()
    }

    fn close(&mut self) {
        if let Some(mut live) = self.live.take() {
            reroute::note_relay_cut(live.listener.stop());
            *ACTIVE_PLAN.write().unwrap() = None;
            if !register(None) {
                network_guard::log("proxy TUN: protection refresh unconfirmed");
            }
        }
        self.installed_routes = None;
        self.publish();
    }

    fn check(&mut self, cancel: &AtomicBool) {
        if cancel.load(Ordering::SeqCst) {
            return;
        }
        let was_ready = self.installed_routes.is_some() && self.probe_ok != Some(false);
        match repair(self.probe(cancel), self.installed_routes.is_some()) {
            Repair::None => {
                self.probe_ok = Some(true);
                self.publish();
                return;
            }
            Repair::Routes => {
                if cancel.load(Ordering::SeqCst) {
                    return;
                }
                let resynced = self.apply();
                self.probe_ok = Some(true);
                self.publish();
                if resynced {
                    reroute::request(reroute::NETWORK);
                }
                return;
            }
            Repair::Interface => (),
        }
        if cancel.load(Ordering::SeqCst) {
            return;
        }
        self.close();
        let recovered = self.apply() && self.probe(cancel);
        if recovered {
            crate::event_history::record(crate::event_history::Code::ProxyRebuilt, None, None);
        }
        if recovered || was_ready {
            reroute::request(reroute::NETWORK);
        }
        if !recovered && self.probe_ok != Some(false) {
            network_guard::log("proxy TUN: self-check failed");
        }
        self.probe_ok = Some(recovered);
        self.publish();
    }
}

/// Rebuilding cuts every proxied connection, so one unanswered probe is not
/// enough: a fresh connection is tried once more before the interface counts
/// as failed (DESIGN §95.11).
fn answers(mut attempt: impl FnMut() -> bool) -> bool {
    attempt() || attempt()
}

#[derive(Debug, PartialEq, Eq)]
enum Repair {
    None,
    Routes,
    Interface,
}

/// What a periodic check repairs. While the interface still answers,
/// unconfirmed routes only need another sync: rebuilding the interface
/// would cut every proxied connection on each interval.
fn repair(interface_answers: bool, routes_confirmed: bool) -> Repair {
    match (interface_answers, routes_confirmed) {
        (false, _) => Repair::Interface,
        (true, false) => Repair::Routes,
        (true, true) => Repair::None,
    }
}

pub(crate) struct Supervisor {
    state: Arc<crate::lock_order::OrderedMutex<State>>,
    published: Arc<crate::lock_order::OrderedMutex<Status>>,
    cancel: Arc<AtomicBool>,
    stop: UnixStream,
    worker: Option<JoinHandle<()>>,
}

/// A checkup can observe the netif without becoming another owner of it.
#[derive(Clone, Default)]
pub(crate) struct StatusChecker {
    state: Weak<crate::lock_order::OrderedMutex<State>>,
    published: Weak<crate::lock_order::OrderedMutex<Status>>,
}

impl StatusChecker {
    pub(crate) fn snapshot(&self) -> Option<Status> {
        let published = self.published.upgrade()?;
        let status = published.lock().unwrap().clone();
        Some(status)
    }

    pub(crate) fn check(&self) -> Option<Status> {
        let state = self.state.upgrade()?;
        let (mut status, plan) = {
            let state = state.lock().unwrap();
            (state.snapshot(), Arc::clone(&state.plan))
        };
        drop(state);
        status.routes_confirmed = status.interface.as_deref().is_some_and(|name| {
            proxy::verified(name, &plan, status.route_count)
        });
        Some(status)
    }
}

impl Supervisor {
    pub(crate) fn start(
        routing: Arc<Routing>,
        journal: &Path,
        boot: &str,
        plan: Plan,
    ) -> io::Result<Self> {
        if boot.is_empty() || boot.bytes().any(|byte| byte.is_ascii_whitespace()) {
            return Err(io::Error::other("current boot identity is unavailable"));
        }
        let (stop, wait) = crate::child_io::unix_pair()?;
        {
            let mut parked = STARTUP_PARKING.lock().unwrap();
            if parked
                .as_ref()
                .is_some_and(|(path, id)| path == journal && id == boot)
            {
                *parked = None;
            }
        }
        let published = Arc::new(crate::lock_order::OrderedMutex::new(
            crate::lock_order::LockRank::TunnelSupervisorPublished,
            Status::default(),
        ));
        let cancel = Arc::new(AtomicBool::new(false));
        let state = Arc::new(crate::lock_order::OrderedMutex::new(
            crate::lock_order::LockRank::TunnelSupervisorState,
            State {
            journal: journal.into(),
            boot: boot.into(),
            routing,
            live: None,
            plan: Arc::new(plan),
            installed_routes: None,
            probe_ok: None,
            sync_error: None,
            published: Arc::clone(&published),
        }));
        {
            let mut inner = state.lock().unwrap();
            inner.apply();
        }
        let watched = Arc::clone(&state);
        let worker_cancel = Arc::clone(&cancel);
        let worker = std::thread::Builder::new()
            .name("ac-proxy-check".into())
            .stack_size(128 * 1024)
            .spawn(move || supervise(watched, worker_cancel, wait));
        let mut supervisor = Self {
            state,
            published,
            cancel,
            stop,
            worker: None,
        };
        supervisor.worker = Some(worker?);
        reroute::request(reroute::CONNECTION);
        Ok(supervisor)
    }

    pub(crate) fn update(&self, plan: Plan, change: Option<&'static str>) -> bool {
        let mut state = self.state.lock().unwrap();
        let routes_changed = *state.plan != plan;
        if routes_changed || state.installed_routes.is_none() {
            state.plan = Arc::new(plan);
            state.apply();
        }
        if let Some(live) = state
            .live
            .as_ref()
            .filter(|_| routes_changed || change.is_some())
        {
            reroute::note_relay_cut(
                live.listener
                    .reroute(&state.routing, change == Some(reroute::PROTECTION)),
            );
            if change == Some(reroute::NETWORK) {
                reroute::note_relay_cut(live.listener.reset_dead_upstreams());
            }
        }
        if routes_changed {
            reroute::request(reroute::RULES);
        }
        state.installed_routes.is_some() && state.probe_ok != Some(false)
    }

    pub(crate) fn snapshot(&self) -> Status {
        self.published.lock().unwrap().clone()
    }

    pub(crate) fn status_checker(&self) -> StatusChecker {
        StatusChecker {
            state: Arc::downgrade(&self.state),
            published: Arc::downgrade(&self.published),
        }
    }

    pub(crate) fn check_status(&self) -> Status {
        self.status_checker().check().unwrap_or_default()
    }

    pub(crate) fn reroute(&self, protection: bool) {
        let state = self.state.lock().unwrap();
        if let Some(live) = &state.live {
            reroute::note_relay_cut(live.listener.reroute(&state.routing, protection));
        }
    }

    pub(crate) fn reset_dead_upstreams(&self) {
        let state = self.state.lock().unwrap();
        if let Some(live) = &state.live {
            reroute::note_relay_cut(live.listener.reset_dead_upstreams());
        }
    }
}

impl Drop for Supervisor {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::SeqCst);
        let _ = self.stop.shutdown(Shutdown::Both);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        let mut state = self.state.lock().unwrap();
        state.close();
        if proxy::restore(&state.journal, Some(&state.boot), false) == "unconfirmed" {
            network_guard::log("proxy TUN: route removal unconfirmed");
        }
        reroute::request(reroute::CONNECTION);
    }
}

fn supervise(state: Arc<crate::lock_order::OrderedMutex<State>>, cancel: Arc<AtomicBool>, stop: UnixStream) {
    let route_watch = RouteWatch::new();
    let mut periodic = Instant::now();
    loop {
        if cancel.load(Ordering::SeqCst) {
            return;
        }
        let remaining = periodic.saturating_duration_since(Instant::now());
        let event = route_watch.as_ref().map_or_else(
            || {
                let mut fd = libc::pollfd {
                    fd: stop.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                if unsafe { libc::poll(&mut fd, 1, remaining.as_millis() as i32) } > 0 {
                    Wake::Stopped
                } else {
                    Wake::Timeout
                }
            },
            |watch| {
                watch.wait_interfaces(
                    remaining,
                    Duration::from_millis(100),
                    Some(stop.as_raw_fd()),
                )
            },
        );
        if matches!(event, Wake::Stopped) || cancel.load(Ordering::SeqCst) {
            return;
        }
        let mut state = state.lock().unwrap();
        // A failed rebuild or route sync produces its own interface events.
        // Retry it on the next interval instead of responding to itself.
        if (state.probe_ok == Some(false) || state.installed_routes.is_none())
            && Instant::now() < periodic
        {
            continue;
        }
        state.check(&cancel);
        periodic = Instant::now() + CHECK_INTERVAL;
    }
}

fn probe(name: &str, cancel: &AtomicBool) -> bool {
    if cancel.load(Ordering::SeqCst) {
        return false;
    }
    let Some(index) = route_owner::interface_index(name).and_then(std::num::NonZeroU32::new) else {
        return false;
    };
    let Ok(socket) = crate::child_io::socket(
        socket2::Domain::IPV4,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    ) else {
        return false;
    };
    if socket.bind_device_by_index_v4(Some(index)).is_err()
        || socket.set_nonblocking(true).is_err()
    {
        return false;
    }
    let deadline = Instant::now() + CHECK_TIMEOUT;
    match socket.connect(&SocketAddr::from((PROBE, PROBE_PORT)).into()) {
        Ok(()) => {}
        Err(error) if error.raw_os_error() == Some(libc::EINPROGRESS) => {
            loop {
                if cancel.load(Ordering::SeqCst) {
                    return false;
                }
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return false;
                }
                let slice = left.min(Duration::from_millis(100)).as_millis().max(1) as i32;
                let mut fd = libc::pollfd {
                    fd: socket.as_raw_fd(),
                    events: libc::POLLOUT,
                    revents: 0,
                };
                let ready = unsafe { libc::poll(&mut fd, 1, slice) };
                if ready > 0 {
                    if socket.take_error().ok().flatten().is_some() {
                        return false;
                    }
                    break;
                }
                if ready < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                    return false;
                }
            }
        }
        Err(_) => return false,
    }
    if socket.set_nonblocking(false).is_err() {
        return false;
    }
    let mut stream: TcpStream = socket.into();
    let mut reply = [0];
    let left = deadline.saturating_duration_since(Instant::now());
    !left.is_zero()
        && !cancel.load(Ordering::SeqCst)
        && stream.set_read_timeout(Some(left)).is_ok()
        && stream.read_exact(&mut reply).is_ok()
        && reply == [PROBE_REPLY]
}

#[cfg(target_os = "macos")]
fn open(routing: Arc<Routing>) -> io::Result<Live> {
    let device = Arc::new(crate::tun::darwin::open()?);
    device.configure_ipv4(LOCAL, PEER, MTU)?;
    let name = device.name().to_owned();
    if register(Some(name.clone())) {
        match Listener::start_tun(routing, device, LOCAL, PEER) {
            Ok(listener) => return Ok(Live { name, listener }),
            Err(error) => {
                register(None);
                return Err(error);
            }
        }
    }
    register(None);
    Err(io::Error::other("protection refresh unconfirmed"))
}

#[cfg(not(target_os = "macos"))]
fn open(_: Arc<Routing>) -> io::Result<Live> {
    let _ = (LOCAL, PEER, MTU);
    Err(io::Error::other("proxy utun requires macOS"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unconfirmed_routes_on_a_working_interface_are_resynced_not_rebuilt() {
        assert_eq!(repair(true, true), Repair::None);
        assert_eq!(repair(true, false), Repair::Routes);
        assert_eq!(repair(false, true), Repair::Interface);
        assert_eq!(repair(false, false), Repair::Interface);
    }

    #[test]
    fn one_missed_probe_reply_is_retried_before_a_rebuild() {
        for (replies, answered, tries) in [
            (vec![true], true, 1),
            (vec![false, true], true, 2),
            (vec![false, false], false, 2),
        ] {
            let mut replies = replies.into_iter();
            let mut made = 0;
            assert_eq!(answers(|| { made += 1; replies.next().unwrap() }), answered);
            assert_eq!(made, tries);
        }
    }

    #[test]
    fn snapshot_does_not_wait_while_supervisor_state_is_busy() {
        let published = Arc::new(crate::lock_order::OrderedMutex::new(
            crate::lock_order::LockRank::TunnelSupervisorPublished,
            Status {
                interface: Some("utun9".into()),
                route_count: 2,
                unparked_hosts: 0,
                ready: true,
                probe_ok: Some(true),
                routes_confirmed: false,
            },
        ));
        let state = Arc::new(crate::lock_order::OrderedMutex::new(
            crate::lock_order::LockRank::TunnelSupervisorState,
            State {
            journal: PathBuf::from("/tmp/unused-proxy-journal"),
            boot: "B1".into(),
            routing: Routing::new(super::super::Table::default()),
            live: None,
            plan: Arc::new(Plan::default()),
            installed_routes: Some(2),
            probe_ok: Some(true),
            sync_error: None,
            published: Arc::clone(&published),
        }));
        let checker = StatusChecker {
            state: Arc::downgrade(&state),
            published: Arc::downgrade(&published),
        };
        // Hold `state` (simulating a slow route sync / probe / PF refresh).
        let _busy = state.lock().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || {
            let _ = tx.send(checker.snapshot());
        });
        let snap = rx
            .recv_timeout(Duration::from_millis(200))
            .expect("StatusChecker::snapshot blocked on busy supervisor state")
            .expect("published status present");
        assert!(snap.ready);
        assert_eq!(snap.interface.as_deref(), Some("utun9"));
        reader.join().unwrap();
    }
}
