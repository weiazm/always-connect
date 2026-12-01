//! The Cisco engine (DESIGN.md §二十一, §21.6, §21.19, §25.4; moved from
//! Swift to Rust in §32.11): Cisco Secure Client runs the tunnel; this
//! drives it through Cisco's own CLI, run in the user's session (only
//! there can Cisco present the keychain certificate).
//!
//! - Log in with the stored password, watch Cisco's state (on every
//!   routing change, else every 15 s),
//!   re-establish a lost session forever (backoff 1, 2, 5, 10, 30 s with
//!   jitter), map everything onto the App's six states.
//! - The kill switch is asked of the background service through
//!   `kill_switch(mode, tunnel, gateways, request)`: wait for confirmed
//!   blocking before each login and hand off only after Cisco is connected.
//! - "Login error." = rejected: never retried on our own (anti-lockout).
//!   "Login failed." at least `approval_timeout_minimum` after the
//!   password went in = the phone approval expired untapped: asked again
//!   after 30 s, 1, 2, 5 min, and after an hour of unanswered approvals
//!   only every 15 minutes (§21.19).
//! - Only a session this App started is managed (§25.4); `owned` is told
//!   to the App, which persists it.
//!
//! One engine thread does everything, as the Swift queue did; it waits
//! on a channel with a deadline (next monitor tick or retry), so an idle
//! engine wakes for nothing. A login blocks it (up to 180 s) exactly as
//! before; a disconnect invalidates the login intent immediately. The CLI reader
//! observes cancellation within its existing 200 ms read wait.

use std::io::{Read, Write};
use std::net::IpAddr;
use std::os::fd::AsRawFd;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

pub const DISCONNECTED: i32 = 0;
pub const CONNECTING: i32 = 1;
pub const AUTHENTICATING: i32 = 2;
pub const AWAITING_APPROVAL: i32 = 3;
pub const CONNECTED: i32 = 4;
pub const RECONNECTING: i32 = 5;

const BACKOFF: [f64; 5] = [1.0, 2.0, 5.0, 10.0, 30.0];
/// After an attempt that got as far as the password (the phone was
/// pushed): an unanswered phone is not pushed every 30 s (§21.6).
const PUSH_BACKOFF: [f64; 4] = [30.0, 60.0, 120.0, 300.0];
const QUIET_AFTER: Duration = Duration::from_secs(3600);
const QUIET_INTERVAL: f64 = 900.0;
/// Cisco's state is asked when the routing table changes (a tunnel
/// coming or going always does) and otherwise every 15 s (§32.15; it was
/// every 4 s, one `vpn` process each time).
pub const MONITOR: Duration = Duration::from_secs(15);
const CHANGE_DEBOUNCE: Duration = Duration::from_secs(2);

mod timeline;
use timeline::{is_certificate_rejection, Operation, Outcome, Phase, Recorder};
use crate::kill_switch::{BLOCKING, CONNECTED as GUARD_CONNECTED};

const PROTECTION_TIMEOUT: Duration = Duration::from_secs(4);
// Local Cisco callback only. The low bits still carry HelperClient.State.
const CERTIFICATE_REJECTED: i32 = 1 << 8;
const CERTIFICATE_FAILURE_DETAIL: &str = "VPN 证书校验失败";

/// Closed error categories reused by the whole diagnostic export.
pub(crate) fn diagnostic_detail(text: &str) -> &'static str {
    timeline::diagnostic_detail(text)
}

/// Rebuild the timeline when it crosses the diagnostic export boundary.
pub(crate) fn diagnostic_timeline(text: &str) -> String {
    timeline::sanitize_export(text)
}

// MARK: - The CLI

pub struct RunResult {
    pub status: i32,
    pub output: String,
}

/// Runs the Cisco CLI to completion (stdout and stderr together),
/// streaming lines to `on_line` — prompts, which end without a newline
/// (": " or "] "), too. `on_start` gets the child's pid.
pub fn run(
    cli: &str,
    args: &[&str],
    input: Option<&str>,
    timeout: Duration,
    on_start: &mut dyn FnMut(u32),
    on_line: &mut dyn FnMut(&str),
) -> RunResult {
    run_interruptible(cli, args, input, timeout, on_start, on_line, &|| false)
}

fn run_interruptible(
    cli: &str,
    args: &[&str],
    input: Option<&str>,
    timeout: Duration,
    on_start: &mut dyn FnMut(u32),
    on_line: &mut dyn FnMut(&str),
    cancelled: &dyn Fn() -> bool,
) -> RunResult {
    run_observed(
        cli,
        args,
        input,
        timeout,
        on_start,
        on_line,
        cancelled,
        &mut |_| {},
        &mut |_| {},
    )
}

fn run_observed(
    cli: &str,
    args: &[&str],
    input: Option<&str>,
    timeout: Duration,
    on_start: &mut dyn FnMut(u32),
    on_line: &mut dyn FnMut(&str),
    cancelled: &dyn Fn() -> bool,
    signal: &mut dyn FnMut(Outcome),
    on_tail: &mut dyn FnMut(&str),
) -> RunResult {
    let Ok((read_end, write_end)) = crate::child_io::pipe() else {
        return RunResult { status: -1, output: String::new() };
    };
    let Ok(err_end) = write_end.try_clone() else {
        return RunResult {
            status: -1,
            output: String::new(),
        };
    };
    let mut cmd = Command::new(cli);
    crate::reset_child_signals(&mut cmd);
    let child = crate::child_io::spawn(cmd
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::from(write_end))
        .stderr(Stdio::from(err_end)));
    // The command holds our copies of the pipe's write end: gone now, or
    // the CLI's exit would never read as end-of-output.
    drop(cmd);
    let Ok(mut child) = child else {
        return RunResult {
            status: -1,
            output: String::new(),
        };
    };
    on_start(child.id());
    if let Some(mut stdin) = child.stdin.take() {
        if let Some(input) = input {
            let _ = stdin.write_all(input.as_bytes());
        }
        // Dropped: closed, so a second prompt reads EOF.
    }
    let mut file = std::fs::File::from(read_end);
    let deadline = Instant::now() + timeout;
    let mut output: Vec<u8> = Vec::new();
    let mut pending: Vec<u8> = Vec::new();
    let mut buffer = [0u8; 4096];
    let mut killed = false;
    let mut kill_started = None;
    let mut forced = false;
    let mut exited = false;
    let mut output_closed = false;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if (left.is_zero() || cancelled()) && !killed {
            if left.is_zero() {
                signal(Outcome::Timeout);
            }
            let _ = unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
            signal(Outcome::Term);
            killed = true;
            kill_started = Some(Instant::now());
        }
        // A CLI ignoring TERM must not hold up the queued daemon disconnect.
        if !exited
            && !forced
            && kill_started.is_some_and(|at| at.elapsed() >= Duration::from_secs(2))
        {
            unsafe { libc::kill(child.id() as i32, libc::SIGKILL) };
            forced = true;
            signal(Outcome::Kill);
        }
        // The CLI's exit ends the run, as before, even if something it
        // started still holds the pipe: check it at least every 200 ms.
        if !exited && matches!(child.try_wait(), Ok(Some(_))) {
            exited = true;
            unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) };
        }
        if exited && output_closed {
            break;
        }
        let wait_ms = if exited {
            0
        } else if killed {
            200
        } else {
            left.as_millis().clamp(1, 200) as i32
        };
        let mut p = libc::pollfd {
            fd: if output_closed { -1 } else { file.as_raw_fd() },
            events: libc::POLLIN,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&mut p, 1, wait_ms) };
        if ready < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            output_closed = true;
            continue;
        }
        if ready == 0 {
            if exited {
                break; // drained
            }
            continue;
        }
        let n = match file.read(&mut buffer) {
            Ok(0) => {
                output_closed = true;
                signal(Outcome::OutputClosed);
                continue;
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) if exited => break,
            Err(_) => {
                output_closed = true;
                continue;
            }
            Ok(n) => n,
        };
        output.extend_from_slice(&buffer[..n]);
        pending.extend_from_slice(&buffer[..n]);
        while let Some(i) = pending.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = pending.drain(..=i).collect();
            on_line(&String::from_utf8_lossy(&line[..line.len() - 1]));
        }
        if pending.ends_with(b": ") || pending.ends_with(b"] ") {
            on_line(&String::from_utf8_lossy(&pending));
            pending.clear();
        }
    }
    // Prompts and complete lines were consumed above. Only this undelivered
    // tail may be added to diagnostics; keep the control callback unchanged.
    if !pending.is_empty() {
        on_tail(&String::from_utf8_lossy(&pending));
    }
    let status = child.wait().ok().and_then(|s| s.code()).unwrap_or(-1);
    RunResult {
        status,
        output: String::from_utf8_lossy(&output).into_owned(),
    }
}

/// The last `>> state: X` the CLI printed.
pub fn parse_state(output: &str) -> Option<String> {
    output.lines().filter_map(|l| l.split_once(">> state: ").map(|(_, s)| s.trim().to_string())).last()
}

/// `vpn stats` "Server Address:" value, when it is an IP literal.
pub fn parse_server_address(stats: &str) -> Option<String> {
    stats.lines().filter(|l| l.contains("Server Address:")).find_map(|l| {
        let (_, value) = l.split_once(':')?;
        value.trim().parse::<IpAddr>().ok().map(|ip| ip.to_string())
    })
}

/// The last `>> error:` line, without the prefix.
pub fn last_error(output: &str) -> Option<String> {
    output.lines().filter_map(|l| l.split_once(">> error: ").map(|(_, e)| e.trim().to_string())).last()
}

/// The tunnel interface holding the default route, or None.
pub fn default_route_tunnel() -> Option<String> {
    crate::connections::default_route_interface().filter(|n| n.starts_with("utun"))
}

/// Classify the gateway response when observed, independently of EOF/reaping.
/// Missing timing stays a rejection rather than scheduling another phone push.
fn approval_expired_at_response(
    output: &str,
    pushed: Option<Instant>,
    failed_at: Option<Instant>,
    minimum: Duration,
) -> bool {
    output.contains("Login failed")
        && !output.contains("Login error")
        && pushed
            .zip(failed_at)
            .is_some_and(|(start, response)| response.saturating_duration_since(start) >= minimum)
}

// MARK: - The engine

pub struct Credentials {
    pub entry: String,
    pub username: String,
    pub password: String,
}

impl Drop for Credentials {
    fn drop(&mut self) {
        // Best effort: no copy of the password outlives the attempt.
        unsafe {
            for b in self.password.as_bytes_mut() {
                std::ptr::write_volatile(b, 0);
            }
        }
    }
}

type KillSwitchHook = dyn Fn(i32, &str, &[String], u64) + Send + Sync;

pub struct Hooks {
    /// (state with failure flags, detail). The App moves it to its main queue.
    pub state: Box<dyn Fn(i32, &str) + Send + Sync>,
    /// 1 = manual, 2 = rejected.
    pub terminal: Box<dyn Fn(i32) + Send + Sync>,
    pub kill_switch: Box<KillSwitchHook>,
    /// Fresh for every (re)connect: the keychain is the only long-term store.
    pub credentials: Box<dyn Fn() -> Option<Credentials> + Send + Sync>,
    /// A fresh, read-only physical-route fact for change/deadline events.
    pub network_available: Box<dyn Fn() -> bool + Send + Sync>,
    /// Before a CLI login: ask Cisco's window app to quit (it holds the
    /// connect capability).
    pub before_login: Box<dyn Fn() + Send + Sync>,
    /// The App started (true) or let go of (false) the Cisco session.
    pub owned: Box<dyn Fn(bool) + Send + Sync>,
    pub log: Box<dyn Fn(&str) + Send + Sync>,
    /// A disconnect() finished.
    pub disconnected: Box<dyn Fn() + Send + Sync>,
}

pub struct Config {
    pub cli: String,
    /// A "Login failed" this soon after the password cannot be an
    /// expired approval; it counts as a rejection.
    pub approval_timeout_minimum: Duration,
    /// The fallback check interval (MONITOR; the harness shortens it).
    pub monitor: Duration,
}

enum Command_ {
    Traced {
        id: u64,
        intent: u32,
        operation: Operation,
        command: Box<Command_>,
    },
    Connect(u32),
    Disconnect(u32),
    /// The user asked for the scheduled retry now (2026-11-24).
    RetryNow(u32),
    Rearm,
    Refresh(u32),
    /// The routing table changed.
    Changed,
    Network {
        available: bool,
        intent: u32,
    },
    #[cfg(test)]
    Barrier(Sender<()>),
}

struct Shared {
    config: Config,
    hooks: Hooks,
    stop_requested: AtomicBool,
    cancel_generation: AtomicU32,
    managing: AtomicBool,
    episode_retries: AtomicU32,
    reported: AtomicI32,
    offline: AtomicBool,
    network: Mutex<crate::offline::Gate>,
    protection: Mutex<Protection>,
    protection_changed: Condvar,
    timeline: Recorder,
}

#[derive(Default)]
struct Protection {
    next_request: u64,
    pending: Option<ProtectionRequest>,
}

struct ProtectionRequest {
    id: u64,
    reply: Option<bool>,
}

pub struct Engine {
    shared: Arc<Shared>,
    tx: Sender<Command_>,
}

struct State {
    intent: u32,
    wanted: bool,
    ever_connected: bool,
    certificate_rejected: bool,
    tunnel_if: String,
    monitor_at: Option<Instant>,
    retry_at: Option<Instant>,
    backoff_index: usize,
    push_backoff_index: usize,
    unanswered_since: Option<Instant>,
    last_kill_switch: Option<i32>,
    last_tick: Option<Instant>,
}

impl State {
    fn login_state(&self) -> i32 {
        if self.ever_connected { RECONNECTING } else { AUTHENTICATING }
    }
}

fn jitter() -> f64 {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0);
    0.8 + (nanos % 1_000_000) as f64 / 1_000_000.0 * 0.4
}

impl Engine {
    pub fn new(config: Config, hooks: Hooks) -> Engine {
        let shared = Arc::new(Shared {
            config,
            hooks,
            stop_requested: AtomicBool::new(false),
            cancel_generation: AtomicU32::new(0),
            managing: AtomicBool::new(false),
            episode_retries: AtomicU32::new(0),
            reported: AtomicI32::new(DISCONNECTED),
            offline: AtomicBool::new(false),
            network: Mutex::new(crate::offline::Gate::default()),
            protection: Mutex::new(Protection::default()),
            protection_changed: Condvar::new(),
            timeline: Recorder::new(),
        });
        let (tx, rx) = mpsc::channel::<Command_>();
        let s = Arc::clone(&shared);
        std::thread::Builder::new()
            .name("ac-cisco".into())
            .stack_size(256 * 1024)
            .spawn(move || {
                let mut st = State {
                    intent: 0,
                    wanted: false,
                    ever_connected: false,
                    certificate_rejected: false,
                    tunnel_if: String::new(),
                    monitor_at: None,
                    retry_at: None,
                    backoff_index: 0,
                    push_backoff_index: 0,
                    unanswered_since: None,
                    last_kill_switch: None,
                    last_tick: None,
                };
                loop {
                    let next = [st.monitor_at, st.retry_at].into_iter().flatten().min();
                    let received = match next {
                        Some(at) => rx.recv_timeout(at.saturating_duration_since(Instant::now())),
                        None => rx.recv().map_err(|_| RecvTimeoutError::Disconnected),
                    };
                    match received {
                        Ok(cmd) => s.command(&mut st, cmd),
                        Err(RecvTimeoutError::Disconnected) => return,
                        Err(RecvTimeoutError::Timeout) => {
                            let now = Instant::now();
                            if st.retry_at.is_some_and(|t| t <= now) {
                                st.retry_at = None;
                                s.attempt(&mut st);
                            }
                            if st.monitor_at.is_some_and(|t| t <= Instant::now()) {
                                st.monitor_at = Some(Instant::now() + s.config.monitor);
                                s.tick(&mut st);
                            }
                        }
                    }
                }
            })
            .expect("cisco engine thread");
        // Routing changes wake the watch at once instead of waiting for
        // the next 15 s check.
        let route_tx = tx.clone();
        let route_shared = Arc::clone(&shared);
        let _ = std::thread::Builder::new()
            .name("ac-cisco-routes".into())
            .stack_size(64 * 1024)
            .spawn(move || {
                let Some(watch) = crate::route_watch::RouteWatch::new() else {
                    return;
                };
                loop {
                    if let crate::route_watch::Wake::Changed { .. } =
                        watch.wait(Duration::from_secs(3600), Duration::from_millis(300), None)
                    {
                        route_shared.observe_network(&route_tx, None);
                        if route_shared
                            .enqueue(
                                &route_tx,
                                Command_::Changed,
                                Operation::Tick,
                                route_shared.current_intent(),
                            )
                            .is_err()
                        {
                            return;
                        }
                    }
                }
            });
        Engine { shared, tx }
    }

    pub fn connect(&self) {
        // Serialize intent publication with stop/network actions. A cancelled
        // queued start cannot adopt the epoch of a later recovery.
        {
            let mut gate = self.shared.network.lock().unwrap();
            self.shared.stop_requested.store(false, Ordering::SeqCst);
            self.shared.set_owned(true);
            gate.start();
            let intent = self.shared.advance_intent();
            let _ = self.shared.enqueue(
                &self.tx,
                Command_::Connect(intent),
                Operation::ConnectRequest,
                intent,
            );
        }
        self.shared.observe_network(&self.tx, None);
    }

    pub fn disconnect(&self) {
        let intent;
        {
            let mut gate = self.shared.network.lock().unwrap();
            gate.stop();
            self.shared.stop_requested.store(true, Ordering::SeqCst);
            intent = self.shared.advance_intent();
            self.shared.set_owned(false);
            let _ = self.shared.enqueue(
                &self.tx,
                Command_::Disconnect(intent),
                Operation::DisconnectRequest,
                intent,
            );
        }
        (self.shared.hooks.log)("disconnect requested");
        if self.shared.is_current(intent) {
            self.shared.post(DISCONNECTED, "正在断开…", false);
        }
    }

    /// Send the scheduled retry now (an expired phone approval). Ignored
    /// unless the engine is waiting between attempts.
    pub fn retry_now(&self) {
        let _ = self.tx.send(Command_::RetryNow(self.shared.current_intent()));
    }

    /// The background service restarted: send it the current kill switch again.
    pub fn rearm(&self) {
        let _ = self.shared.enqueue(
            &self.tx,
            Command_::Rearm,
            Operation::Rearm,
            self.shared.current_intent(),
        );
    }

    pub fn protection_pending(&self, request: u64) -> bool {
        self.shared.protection.lock().unwrap().pending.as_ref()
            .is_some_and(|p| p.id == request && p.reply.is_none())
    }

    pub fn protection_reply(&self, request: u64, applied: bool) {
        self.shared.protection_reply(request, applied);
    }

    /// Launch / panel open with the App's stored "owned" flag set: adopt a
    /// tunnel Cisco already has up.
    pub fn refresh(&self) {
        {
            let mut gate = self.shared.network.lock().unwrap();
            self.shared.managing.store(true, Ordering::SeqCst);
            gate.start();
            let intent = self.shared.current_intent();
            let _ = self.shared.enqueue(
                &self.tx,
                Command_::Refresh(intent),
                Operation::Refresh,
                intent,
            );
        }
        self.shared.observe_network(&self.tx, None);
    }

    /// A system path event (also used by the fake-CLI wiring harness).
    pub fn network_changed(&self) {
        self.shared.observe_network(&self.tx, None);
        let _ = self.shared.enqueue(
            &self.tx,
            Command_::Changed,
            Operation::Tick,
            self.shared.current_intent(),
        );
    }

    /// Sanitized memory-only diagnostics; never waits for the worker or runs CLI.
    pub fn timeline_text(&self) -> String {
        self.shared.timeline.text()
    }

    pub fn is_managing(&self) -> bool {
        self.shared.managing.load(Ordering::SeqCst)
    }

    pub fn episode_retries(&self) -> u32 {
        self.shared.episode_retries.load(Ordering::SeqCst)
    }
}

impl Shared {
    fn protection_reply(&self, request: u64, applied: bool) {
        let mut protection = self.protection.lock().unwrap();
        if let Some(pending) = protection.pending.as_mut()
            .filter(|p| p.id == request && p.reply.is_none())
        {
            pending.reply = Some(applied);
            self.protection_changed.notify_one();
        }
    }

    fn enqueue(
        &self,
        tx: &Sender<Command_>,
        command: Command_,
        operation: Operation,
        intent: u32,
    ) -> Result<(), ()> {
        let id = self.timeline.queued(operation, intent);
        tx.send(Command_::Traced {
            id,
            operation,
            intent,
            command: Box::new(command),
        })
        .map_err(|_| ())
    }

    fn advance_intent(&self) -> u32 {
        let old = {
            let mut protection = self.protection.lock().unwrap();
            let old = self.cancel_generation.fetch_add(1, Ordering::SeqCst);
            protection.pending = None;
            self.protection_changed.notify_one();
            old
        };
        if old != 0 {
            let trace = self.timeline.begin(Operation::Intent, old);
            trace.note(Phase::Cancel, Outcome::Cancelled);
            trace.result(Outcome::Cancelled);
        }
        old.wrapping_add(1)
    }

    fn stage<T>(&self, operation: Operation, intent: u32, body: impl FnOnce() -> T) -> T {
        let trace = self.timeline.begin(operation, intent);
        let result = body();
        if !self.permits_attempt(intent) {
            trace.note(Phase::Cancel, Outcome::Cancelled);
            trace.result(Outcome::Cancelled);
        }
        result
    }

    /// Reuses routing events and one debounce deadline, independently of the
    /// worker which may be blocked inside Cisco's connect CLI.
    fn observe_network(self: &Arc<Self>, tx: &Sender<Command_>, deadline: Option<u64>) {
        let available = (self.hooks.network_available)();
        let mut gate = self.network.lock().unwrap();
        let actions = match deadline {
            Some(token) => gate.deadline(token, available),
            None => gate.observe(available),
        };
        self.offline.store(gate.paused, Ordering::SeqCst);
        for action in actions {
            match action {
                crate::offline::Action::Deadline(token) => {
                    let weak = Arc::downgrade(self);
                    let tx = tx.clone();
                    let _ = std::thread::Builder::new()
                        .name("ac-offline-debounce".into())
                        .stack_size(32 * 1024)
                        .spawn(move || {
                            std::thread::sleep(Duration::from_secs(2));
                            if let Some(shared) = weak.upgrade() {
                                shared.observe_network(&tx, Some(token));
                            }
                        });
                }
                crate::offline::Action::Cancel => {
                    let intent = self.advance_intent();
                    let _ = self.enqueue(
                        tx,
                        Command_::Network {
                            available: false,
                            intent,
                        },
                        Operation::Pause,
                        intent,
                    );
                }
                crate::offline::Action::Resume => {
                    let intent = self.current_intent();
                    let _ = self.enqueue(
                        tx,
                        Command_::Network {
                            available: true,
                            intent,
                        },
                        Operation::Resume,
                        intent,
                    );
                }
            }
        }
    }

    fn set_owned(&self, owned: bool) {
        self.managing.store(owned, Ordering::SeqCst);
        (self.hooks.owned)(owned);
    }

    fn stopped(&self) -> bool {
        self.stop_requested.load(Ordering::SeqCst) || self.offline.load(Ordering::SeqCst)
    }

    fn current_intent(&self) -> u32 {
        self.cancel_generation.load(Ordering::SeqCst)
    }

    fn is_current(&self, intent: u32) -> bool {
        self.current_intent() == intent
    }

    fn permits_attempt(&self, intent: u32) -> bool {
        self.is_current(intent) && !self.stopped()
    }

    fn cli(
        &self,
        intent: u32,
        args: &[&str],
        input: Option<&str>,
        timeout: Duration,
        on_line: &mut dyn FnMut(&str),
    ) -> RunResult {
        let operation = match args {
            ["state"] => Operation::State,
            ["stats"] => Operation::Stats,
            ["disconnect"] => Operation::Disconnect,
            _ => Operation::Connect,
        };
        let trace = self.timeline.begin(operation, intent);
        // A state read touches only the local daemon: going offline does not
        // cancel it (the offline pause must see whether Cisco holds a
        // session); a stop or a newer intent still does.
        let cancelled = || match args {
            ["disconnect"] => false,
            ["state"] => !self.is_current(intent) || self.stop_requested.load(Ordering::SeqCst),
            _ => !self.permits_attempt(intent),
        };
        if cancelled() {
            trace.note(Phase::Cancel, Outcome::Cancelled);
            trace.result(Outcome::Cancelled);
            return RunResult {
                status: -1,
                output: String::new(),
            };
        }
        let mut on_start = |pid: u32| {
            // The child is unreaped here. Never keep a PID across a wait/reap:
            // the cancellation predicate instead follows the login intent.
            if cancelled() {
                unsafe { libc::kill(pid as i32, libc::SIGTERM) };
                trace.note(Phase::Cancel, Outcome::Term);
            }
        };
        let mut current_line = |line: &str| {
            trace.cli_line(line);
            if !cancelled() {
                on_line(line);
            }
        };
        let termination = std::cell::Cell::new(Outcome::Completed);
        let mut signal = |outcome| {
            trace.note(
                if outcome == Outcome::OutputClosed {
                    Phase::OutputClosed
                } else {
                    Phase::Cancel
                },
                outcome,
            );
            match outcome {
                Outcome::Kill => termination.set(outcome),
                Outcome::Timeout if termination.get() != Outcome::Kill => termination.set(outcome),
                Outcome::Term if termination.get() == Outcome::Completed => {
                    termination.set(outcome)
                }
                _ => {}
            }
        };
        let mut result = run_observed(
            &self.config.cli,
            args,
            input,
            timeout,
            &mut on_start,
            &mut current_line,
            &cancelled,
            &mut signal,
            &mut |tail| trace.cli_line(tail),
        );
        trace.result(if termination.get() != Outcome::Completed {
            termination.get()
        } else if cancelled() {
            Outcome::Cancelled
        } else if result.status == 0 {
            Outcome::Success
        } else {
            Outcome::Failed
        });
        if cancelled() {
            result.status = -1;
            result.output.clear();
        }
        result
    }

    fn state_now(&self, intent: u32) -> Option<String> {
        let state = self.cli(intent, &["state"], None, Duration::from_secs(30), &mut |_| {});
        (state.status == 0).then(|| parse_state(&state.output)).flatten()
    }

    fn post(&self, state: i32, detail: &str, certificate_rejected: bool) {
        if state != DISCONNECTED && self.stop_requested.load(Ordering::SeqCst) { return; }
        if state != DISCONNECTED && self.offline.load(Ordering::SeqCst) && detail != "等待网络恢复" { return; }
        let flags = if certificate_rejected { CERTIFICATE_REJECTED } else { 0 };
        (self.hooks.state)(state | flags, detail);
    }

    fn report(&self, st: &State, state: i32, detail: &str) {
        self.reported.store(state, Ordering::SeqCst);
        (self.hooks.log)(&format!("state={state} {detail}"));
        self.post(state, detail, st.certificate_rejected);
    }

    fn reported(&self) -> i32 {
        self.reported.load(Ordering::SeqCst)
    }

    fn send_kill_switch(&self, intent: u32, mode: i32, tun: &str, gateways: &[String]) -> bool {
        let request = {
            let mut protection = self.protection.lock().unwrap();
            if !self.is_current(intent) || self.stop_requested.load(Ordering::SeqCst)
                || (mode == GUARD_CONNECTED && self.offline.load(Ordering::SeqCst))
            {
                return false;
            }
            protection.next_request += 1;
            let request = protection.next_request;
            protection.pending = Some(ProtectionRequest { id: request, reply: None });
            request
        };
        let trace = self.timeline.begin(Operation::Protection, intent);
        (self.hooks.log)(&format!("killswitch mode={mode} gateways={}", gateways.len()));
        (self.hooks.kill_switch)(mode, tun, gateways, request);
        let (mut protection, deadline) = self.protection_changed.wait_timeout_while(
            self.protection.lock().unwrap(),
            PROTECTION_TIMEOUT,
            |state| state.pending.as_ref().is_some_and(|p| p.id == request && p.reply.is_none()),
        ).unwrap();
        let result = protection.pending.take().and_then(|pending| pending.reply);
        let applied = self.is_current(intent) && result == Some(true);
        trace.result(match result {
            Some(true) if applied => Outcome::Success,
            Some(false) => Outcome::Failed,
            None if deadline.timed_out() => Outcome::Timeout,
            _ => Outcome::Cancelled,
        });
        applied
    }

    fn block(&self, st: &mut State) -> bool {
        // The background service owns the verified gateway list and port.
        let applied = self.send_kill_switch(st.intent, BLOCKING, "", &[]);
        st.last_kill_switch = applied.then_some(BLOCKING);
        applied
    }

    fn report_reconnecting(&self, st: &mut State, detail: &str) {
        let protected = self.block(st);
        if self.permits_attempt(st.intent) {
            if protected {
                self.report(st, RECONNECTING, detail);
            } else {
                self.report(st, RECONNECTING, &format!("{detail}，断线保护未确认"));
            }
        }
    }

    fn command(&self, st: &mut State, cmd: Command_) {
        match cmd {
            Command_::Traced {
                id,
                intent,
                operation,
                command,
            } => {
                let trace = self.timeline.start(id, operation, intent);
                if !self.is_current(intent) {
                    trace.note(Phase::Cancel, Outcome::Cancelled);
                }
                self.command(st, *command);
                if !self.is_current(intent) {
                    trace.result(Outcome::Cancelled);
                }
            }
            Command_::RetryNow(intent) => {
                // Only a wait between attempts: a running login or a
                // connected tunnel is never doubled.
                if self.is_current(intent) && st.wanted && st.retry_at.is_some()
                    && !self.stop_requested.load(Ordering::SeqCst) && !self.offline.load(Ordering::SeqCst) {
                    st.retry_at = None;
                    self.attempt(st);
                }
            }
            Command_::Connect(intent) => {
                if !self.is_current(intent) || self.stop_requested.load(Ordering::SeqCst) {
                    return;
                }
                st.intent = intent;
                st.wanted = true;
                st.retry_at = None;
                if self.offline.load(Ordering::SeqCst) {
                    self.report(st, RECONNECTING, "等待网络恢复");
                    return;
                }
                st.backoff_index = 0;
                st.push_backoff_index = 0;
                st.unanswered_since = None;
                self.attempt(st);
                if self.permits_attempt(intent) && st.monitor_at.is_none() {
                    st.monitor_at = Some(Instant::now() + self.config.monitor);
                }
            }
            Command_::Network { available, intent } => {
                if !self.is_current(intent)
                    || !self.managing.load(Ordering::SeqCst)
                    || self.stop_requested.load(Ordering::SeqCst)
                {
                    return;
                }
                // The desired start may itself have been superseded while queued.
                st.intent = intent;
                st.wanted = true;
                st.retry_at = None;
                st.monitor_at = None;
                if !available {
                    // Keep ownership and the held set. Never use manual-stop's
                    // release path for an unavailable physical network.
                    if st.last_kill_switch.is_some() {
                        self.block(st);
                    }
                    // Only an unfinished login is cancelled. A session Cisco
                    // already holds (Connected, or resuming it as
                    // Reconnecting) is left to Cisco: disconnecting it would
                    // cost a new phone approval, and automatic VPN
                    // disconnects must be opt-in (AGENTS.md, DESIGN §64.2).
                    let state = self.state_now(st.intent);
                    if !matches!(state.as_deref(), Some("Connected" | "Reconnecting")) {
                        self.cli(
                            st.intent,
                            &["disconnect"],
                            None,
                            Duration::from_secs(30),
                            &mut |_| {},
                        );
                    }
                    if self.is_current(intent) {
                        self.report(st, RECONNECTING, "等待网络恢复");
                    }
                } else if !self.stopped() {
                    st.backoff_index = 0;
                    st.monitor_at = Some(Instant::now() + self.config.monitor);
                    // Cisco may have kept or resumed its session meanwhile:
                    // adopt it instead of logging in over it.
                    self.attempt(st);
                }
            }
            Command_::Disconnect(intent) => {
                st.intent = intent;
                st.wanted = false;
                st.retry_at = None;
                st.last_kill_switch = None;
                st.monitor_at = None;
                self.cli(
                    st.intent,
                    &["disconnect"],
                    None,
                    Duration::from_secs(30),
                    &mut |_| {},
                );
                st.ever_connected = false;
                st.certificate_rejected = false;
                self.episode_retries.store(0, Ordering::SeqCst);
                if self.is_current(intent) {
                    self.report(st, DISCONNECTED, "manual disconnect");
                    (self.hooks.terminal)(1);
                }
                // Every stop still acknowledges its FIFO cleanup barrier.
                (self.hooks.disconnected)();
            }
            #[cfg(test)]
            Command_::Barrier(done) => {
                let _ = done.send(());
            }
            Command_::Rearm => {
                if st.certificate_rejected {
                    self.block(st);
                    if self.permits_attempt(st.intent) {
                        self.report(st, st.login_state(), CERTIFICATE_FAILURE_DETAIL);
                    }
                    return;
                }
                match st.last_kill_switch {
                    Some(GUARD_CONNECTED) if self.permits_attempt(st.intent) => self.adopt_connected(st),
                    Some(_) => { self.block(st); }
                    None if st.wanted => { self.block(st); }
                    None => {}
                }
            }
            Command_::Changed => {
                let recent = st.last_tick.is_some_and(|t| t.elapsed() < CHANGE_DEBOUNCE);
                if st.monitor_at.is_some() && !recent {
                    st.monitor_at = Some(Instant::now() + self.config.monitor);
                    self.tick(st);
                }
            }
            Command_::Refresh(intent) => {
                if !self.permits_attempt(intent) {
                    return;
                }
                st.intent = intent;
                let state = self.state_now(intent);
                if state.as_deref() == Some("Connected") && self.reported() != CONNECTED {
                    st.wanted = true;
                    self.adopt_connected(st);
                    if st.monitor_at.is_none() {
                        st.monitor_at = Some(Instant::now() + self.config.monitor);
                    }
                } else if state.as_deref() == Some("Reconnecting") && !st.wanted {
                    st.wanted = true;
                    st.ever_connected = true;
                    st.monitor_at = Some(Instant::now() + self.config.monitor);
                    self.report_reconnecting(st, "Cisco 正在重连");
                } else if state.as_deref() == Some("Disconnected") && !st.wanted {
                    // Ours once, gone since, not being brought back: forget it.
                    self.set_owned(false);
                }
            }
        }
    }

    fn attempt(&self, st: &mut State) {
        let intent = st.intent;
        st.retry_at = None;
        if !st.wanted || !self.permits_attempt(intent) {
            return;
        }
        match self.state_now(intent).as_deref() {
            Some("Connected") => {
                if st.certificate_rejected {
                    self.schedule_retry(st, CERTIFICATE_FAILURE_DETAIL, false, false);
                } else {
                    self.adopt_connected(st);
                }
                return;
            }
            Some("Reconnecting") => {
                st.ever_connected = true;
                self.report_reconnecting(st, "Cisco 正在重连");
                return;
            }
            _ => {}
        }
        if !self.permits_attempt(intent) {
            return;
        }
        if !self.block(st) {
            self.schedule_retry(st, "断线保护未确认，暂不登录", false, false);
            return;
        }
        if !self.permits_attempt(intent) {
            return;
        }
        let credentials = {
            let trace = self.timeline.begin(Operation::Credentials, intent);
            let result = (self.hooks.credentials)();
            trace.result(if !self.permits_attempt(intent) {
                Outcome::Cancelled
            } else if result.is_some() {
                Outcome::Success
            } else {
                Outcome::Failed
            });
            result
        };
        if !self.permits_attempt(intent) {
            return;
        }
        let Some(credentials) = credentials else {
            self.report(st, DISCONNECTED, "未设置凭据");
            return;
        };
        self.stage(Operation::GuiWait, intent, || (self.hooks.before_login)());
        // Credentials / quitting the Cisco window can block. A stop during
        // either operation must not start a new CLI login afterwards.
        if !self.permits_attempt(intent) {
            return;
        }
        self.report(
            st,
            st.login_state(),
            &format!("正在登录 {}", credentials.entry),
        );
        let mut input = format!(
            "connect {}\n{}\n{}\n",
            credentials.entry, credentials.username, credentials.password
        );
        let mut pushed: Option<Instant> = None;
        let mut failed_at: Option<Instant> = None;
        let mut rejected_this_login = false;
        let result = self.cli(
            intent,
            &["-s"],
            Some(&input),
            Duration::from_secs(180),
            &mut |line: &str| {
                if !self.permits_attempt(intent) {
                    return;
                }
                if is_certificate_rejection(line) {
                    if !rejected_this_login {
                        rejected_this_login = true;
                        st.certificate_rejected = true;
                        self.report(st, st.login_state(), CERTIFICATE_FAILURE_DETAIL);
                    }
                    return;
                }
                if rejected_this_login {
                    return;
                }
                if line.contains("Login failed") || line.contains("Login error") {
                    failed_at.get_or_insert_with(Instant::now);
                }
                if line.contains(">> ") && !line.contains("Username") {
                    (self.hooks.log)(&format!("cisco: {}", line.trim()));
                }
                if line.contains("Username:") {
                    // The password goes in right after; the gateway then
                    // pushes an approval and waits for it silently.
                    if pushed.is_none() {
                        pushed = Some(Instant::now());
                    }
                    self.post(AWAITING_APPROVAL, "已提交密码，等你在手机上确认登录", st.certificate_rejected);
                } else if line.contains(">> notice: Establishing VPN") {
                    self.post(CONNECTING, &line.replace("  >> notice: ", ""), st.certificate_rejected);
                }
            },
        );
        unsafe {
            for b in input.as_bytes_mut() {
                std::ptr::write_volatile(b, 0);
            }
        }
        drop(credentials);
        if !self.permits_attempt(intent) {
            return;
        }
        let output = result.output;
        // A refusal wins over any success or generic Login error in the same
        // invocation, including details found only in the final partial line.
        if rejected_this_login || output.lines().any(is_certificate_rejection) {
            st.certificate_rejected = true;
            self.schedule_retry(st, CERTIFICATE_FAILURE_DETAIL, pushed.is_some(), false);
            return;
        }
        if result.status == 0 && parse_state(&output).as_deref() == Some("Connected") {
            if st.certificate_rejected && !output.contains(">> notice: Establishing VPN") {
                self.schedule_retry(st, CERTIFICATE_FAILURE_DETAIL, pushed.is_some(), false);
                return;
            }
            self.confirm_connected(st);
            return;
        }
        let approval_expired = approval_expired_at_response(
            &output,
            pushed,
            failed_at,
            self.config.approval_timeout_minimum,
        );
        if approval_expired {
            // Nobody tapped approve in time: ask again later, more and
            // more slowly.
            if st.unanswered_since.is_none() {
                st.unanswered_since = Some(Instant::now());
            }
            self.schedule_retry(st, "手机上的批准已超时", true, true);
            return;
        }
        if output.contains("Login error") || output.contains("Login failed") {
            // Anti-lockout: never retry a rejected login on our own. The
            // session is no longer ours (§25.4).
            self.set_owned(false);
            st.wanted = false;
            st.monitor_at = None;
            self.report(st, DISCONNECTED, "账号或密码被拒绝，请检查凭据");
            (self.hooks.terminal)(2);
            return;
        }
        let error = last_error(&output).unwrap_or_else(|| "连接未完成".into());
        self.schedule_retry(st, &error, pushed.is_some(), false);
    }

    fn schedule_retry(&self, st: &mut State, error: &str, pushed: bool, approval_expired: bool) {
        if !st.wanted || !self.permits_attempt(st.intent) || st.retry_at.is_some() {
            return;
        }
        let mut base;
        if pushed {
            base = PUSH_BACKOFF[st.push_backoff_index.min(PUSH_BACKOFF.len() - 1)];
            st.push_backoff_index += 1;
            if st
                .unanswered_since
                .is_some_and(|t| t.elapsed() >= QUIET_AFTER)
            {
                base = QUIET_INTERVAL;
            }
        } else {
            base = BACKOFF[st.backoff_index.min(BACKOFF.len() - 1)];
            st.backoff_index += 1;
        }
        let delay = base * jitter();
        if st.ever_connected {
            self.episode_retries.fetch_add(1, Ordering::SeqCst);
        }
        let wait = delay.round() as u64;
        let when = if wait >= 120 {
            format!("{} 分钟", wait / 60)
        } else {
            format!("{wait} 秒")
        };
        let detail = if approval_expired {
            format!("{error}，{when}后重新发起批准")
        } else {
            format!("{error}；{when}后重试")
        };
        self.report(st, st.login_state(), &detail);
        st.retry_at = Some(Instant::now() + Duration::from_secs_f64(delay));
    }

    fn adopt_connected(&self, st: &mut State) {
        // Only a subsequent authenticated CLI attempt can resolve a refusal.
        // State, stats or a restarted service can still refer to the old tunnel.
        if !st.certificate_rejected {
            self.confirm_connected(st);
        }
    }

    fn confirm_connected(&self, st: &mut State) {
        if st.last_kill_switch != Some(BLOCKING) && !self.block(st) {
            if self.permits_attempt(st.intent) {
                self.report(st, RECONNECTING, "Cisco 已连上，断线保护未确认");
            }
            return;
        }
        let stats = self.cli(st.intent, &["stats"], None, Duration::from_secs(30), &mut |_| {});
        let gateway = (stats.status == 0).then(|| parse_server_address(&stats.output)).flatten();
        if !self.permits_attempt(st.intent) {
            return;
        }
        // The connect stream can contain the old session, and the daemon can
        // lose the tunnel while stats is collected. Recheck before switching.
        let state = self.state_now(st.intent);
        if !self.permits_attempt(st.intent) {
            return;
        }
        let Some(gateway) = gateway.filter(|_| state.as_deref() == Some("Connected")) else {
            self.report_reconnecting(st, "Cisco 会话尚未确认");
            if state.as_deref() == Some("Disconnected") {
                self.schedule_retry(st, "连接未完成", false, false);
            }
            return;
        };
        let tunnel = default_route_tunnel().unwrap_or_default();
        st.ever_connected = true;
        if !self.send_kill_switch(st.intent, GUARD_CONNECTED, &tunnel, &[gateway]) {
            if self.permits_attempt(st.intent) {
                self.report_reconnecting(st, "Cisco 已连上，正在确认断线保护");
            }
            return;
        }
        if !self.permits_attempt(st.intent) {
            return;
        }
        st.last_kill_switch = Some(GUARD_CONNECTED);
        st.tunnel_if = tunnel;
        self.episode_retries.store(0, Ordering::SeqCst);
        st.backoff_index = 0;
        st.push_backoff_index = 0;
        st.unanswered_since = None;
        st.retry_at = None;
        st.certificate_rejected = false;
        self.report(st, CONNECTED, "已连接（经 Cisco）");
    }

    fn tick(&self, st: &mut State) {
        self.stage(Operation::Tick, st.intent, || self.tick_inner(st));
    }

    fn tick_inner(&self, st: &mut State) {
        // A disconnect the user asked for may be waiting behind this
        // check: a "Disconnected" now is that, not a drop to block and
        // retry (2026-11-06: switching to the own connection disconnects
        // Cisco, the routing change woke this check first).
        if !st.wanted || !self.permits_attempt(st.intent) {
            return;
        }
        st.last_tick = Some(Instant::now());
        let state = self.state_now(st.intent);
        if !self.permits_attempt(st.intent) {
            return;
        }
        self.timeline.observe_state(st.intent, state.as_deref());
        match state.as_deref() {
            Some("Connected") => {
                let tun = default_route_tunnel().unwrap_or_default();
                if self.reported() != CONNECTED || tun != st.tunnel_if {
                    self.adopt_connected(st);
                }
            }
            Some("Reconnecting") => {
                // Cisco is resuming its own session: hold the line.
                if st.last_kill_switch != Some(BLOCKING) || self.reported() != RECONNECTING {
                    self.report_reconnecting(st, "Cisco 正在重连");
                }
            }
            Some("Disconnected") => {
                // A session that was up is gone: block, then log in again.
                if !st.ever_connected {
                    return;
                }
                if st.last_kill_switch != Some(BLOCKING) || self.reported() == CONNECTED {
                    self.report_reconnecting(st, "Cisco 已断开");
                }
                self.schedule_retry(st, "会话已断开", false, false);
            }
            _ => {}
        }
    }
}

#[cfg(test)]
fn accept_protection() -> (Box<KillSwitchHook>, impl FnOnce(&Engine)) {
    let shared = Arc::new(Mutex::new(std::sync::Weak::<Shared>::new()));
    let attached = Arc::clone(&shared);
    (
        Box::new(move |_, _, _, request| {
            shared.lock().unwrap().upgrade().unwrap().protection_reply(request, true);
        }),
        move |engine| *attached.lock().unwrap() = Arc::downgrade(&engine.shared),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disconnect_during_login_preparation_never_starts_cli_or_retries() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "ac-cancel-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&dir).unwrap();
        let cli = dir.join("vpn");
        std::fs::write(&cli, "#!/bin/sh\ncase \"$1\" in\nstate) echo '>> state: Disconnected';;\n-s) touch \"$(dirname \"$0\")/login\";;\ndisconnect) touch \"$(dirname \"$0\")/cancel\";;\nesac\n").unwrap();
        std::fs::set_permissions(&cli, std::fs::Permissions::from_mode(0o700)).unwrap();
        let (entered, wait_entered) = mpsc::channel();
        let (release, wait_release) = mpsc::channel();
        let wait_release = Mutex::new(wait_release);
        let (done, wait_done) = mpsc::channel();
        let (kill_switch, attach) = accept_protection();
        let engine = Engine::new(
            Config {
                cli: cli.to_str().unwrap().into(),
                approval_timeout_minimum: Duration::from_secs(20),
                monitor: MONITOR,
            },
            Hooks {
                state: Box::new(|_, _| {}),
                terminal: Box::new(|_| {}),
                kill_switch,
                credentials: Box::new(|| {
                    Some(Credentials {
                        entry: "VPN-A".into(),
                        username: "u".into(),
                        password: "p".into(),
                    })
                }),
                network_available: Box::new(|| true),
                before_login: Box::new(move || {
                    entered.send(()).unwrap();
                    wait_release.lock().unwrap().recv().unwrap();
                }),
                owned: Box::new(|_| {}),
                log: Box::new(|_| {}),
                disconnected: Box::new(move || {
                    let _ = done.send(());
                }),
            },
        );
        attach(&engine);
        engine.connect();
        wait_entered.recv_timeout(Duration::from_secs(15)).unwrap();
        engine.disconnect();
        release.send(()).unwrap();
        wait_done.recv_timeout(Duration::from_secs(15)).unwrap();
        assert!(
            !dir.join("login").exists(),
            "cancelled preparation must never submit a login"
        );
        assert!(
            dir.join("cancel").exists(),
            "Cisco daemon must receive disconnect, not just CLI termination"
        );
        assert!(!engine.is_managing());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn parsing() {
        let out = "  >> state: Connecting\n  >> notice: x\n  >> state: Connected\n";
        assert_eq!(parse_state(out).as_deref(), Some("Connected"));
        assert_eq!(parse_state("nothing"), None);
        assert_eq!(
            parse_state("\r  >> state: Unknown\n\r  >> state: Disconnected\nVPN> ").as_deref(),
            Some("Disconnected")
        );
        assert_eq!(parse_server_address("  Server Address:   198.51.100.9\n").as_deref(), Some("198.51.100.9"));
        assert_eq!(parse_server_address("  Server Address: gw.example\n"), None);
        assert_eq!(last_error("  >> error: one\n  >> error: two \n").as_deref(), Some("two"));
        assert_eq!(parse_server_address("Server Address: fe80::1\n").as_deref(), Some("fe80::1"));
        assert_eq!(parse_server_address("Server Address: 1.invalid\n"), None);
    }

    #[test]
    fn term_ignoring_cli_has_a_bounded_shutdown() {
        for script in [
            "trap '' TERM; exec sleep 30",
            "exec 1>&- 2>&-; trap '' TERM; exec sleep 30",
        ] {
            let start = Instant::now();
            let result = run(
                "/bin/sh",
                &["-c", script],
                None,
                Duration::from_millis(300),
                &mut |_| {},
                &mut |_| {},
            );
            assert_ne!(result.status, 0);
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "TERM refusal or closed output must not wedge the engine"
            );
        }
    }

    #[test]
    fn run_streams_lines_and_prompts() {
        let mut lines = Vec::new();
        let r = run("/bin/sh", &["-c", "printf 'a\\nUsername: '; read x; printf '\\nb\\n'; exit 3"], Some("u\n"),
                    Duration::from_secs(5), &mut |_| {}, &mut |l| lines.push(l.to_string()));
        assert_eq!(r.status, 3);
        // Whether the newline after the prompt comes as its own (empty)
        // line depends on how the reads split the output: ignore it.
        lines.retain(|l| !l.is_empty());
        assert_eq!(lines, vec!["a", "Username: ", "b"]);
        let t = Instant::now();
        let r = run("/bin/sleep", &["10"], None, Duration::from_millis(300), &mut |_| {}, &mut |_| {});
        assert!(t.elapsed() < Duration::from_secs(3) && r.status != 0, "timed out and ended");
    }
}

#[cfg(test)]
mod intent_tests;
