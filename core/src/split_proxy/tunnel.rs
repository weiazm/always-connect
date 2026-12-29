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

    fn probe(&self) -> bool {
        self.live.as_ref().is_some_and(|live| answers(|| probe(&live.name)))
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
    }

    fn check(&mut self) {
        let was_ready = self.installed_routes.is_some() && self.probe_ok != Some(false);
        match repair(self.probe(), self.installed_routes.is_some()) {
            Repair::None => {
                self.probe_ok = Some(true);
                return;
            }
            Repair::Routes => {
                let resynced = self.apply();
                self.probe_ok = Some(true);
                if resynced {
                    reroute::request(reroute::NETWORK);
                }
                return;
            }
            Repair::Interface => (),
        }
        self.close();
        let recovered = self.apply() && self.probe();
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
    state: Arc<Mutex<State>>,
    stop: UnixStream,
    worker: Option<JoinHandle<()>>,
}

/// A checkup can observe the netif without becoming another owner of it.
#[derive(Clone, Default)]
pub(crate) struct StatusChecker(Weak<Mutex<State>>);

impl StatusChecker {
    pub(crate) fn snapshot(&self) -> Option<Status> {
        let state = self.0.upgrade()?;
        let status = state.lock().unwrap().snapshot();
        Some(status)
    }

    pub(crate) fn check(&self) -> Option<Status> {
        let state = self.0.upgrade()?;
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
        let state = Arc::new(Mutex::new(State {
            journal: journal.into(),
            boot: boot.into(),
            routing,
            live: None,
            plan: Arc::new(plan),
            installed_routes: None,
            probe_ok: None,
            sync_error: None,
        }));
        {
            let mut inner = state.lock().unwrap();
            inner.apply();
        }
        let watched = Arc::clone(&state);
        let worker = std::thread::Builder::new()
            .name("ac-proxy-check".into())
            .stack_size(128 * 1024)
            .spawn(move || supervise(watched, wait));
        let mut supervisor = Self {
            state,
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
        self.state.lock().unwrap().snapshot()
    }

    pub(crate) fn status_checker(&self) -> StatusChecker {
        StatusChecker(Arc::downgrade(&self.state))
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

fn supervise(state: Arc<Mutex<State>>, stop: UnixStream) {
    let route_watch = RouteWatch::new();
    let mut periodic = Instant::now();
    loop {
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
        if matches!(event, Wake::Stopped) {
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
        state.check();
        periodic = Instant::now() + CHECK_INTERVAL;
    }
}

fn probe(name: &str) -> bool {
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
        || socket
            .connect_timeout(&SocketAddr::from((PROBE, PROBE_PORT)).into(), CHECK_TIMEOUT)
            .is_err()
    {
        return false;
    }
    let mut stream: TcpStream = socket.into();
    let mut reply = [0];
    stream.set_read_timeout(Some(CHECK_TIMEOUT)).is_ok()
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
}
