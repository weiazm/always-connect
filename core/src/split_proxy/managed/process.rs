//! Binary verification, unprivileged spawning over stdin pipe, authenticated
//! loopback readiness verification, bounded error mapping, and process cleanup
//! (spec/sing-box-proxy.md §3, §6).

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::split_proxy::protocol::socks5_hello;

/// Root-owned install path of the bundled minimal proxy engine.
pub const BUNDLED_BIN: &str =
    "/Library/Application Support/AlwaysConnect-proxy-engine/bin/alwaysconnect-proxy";

/// Legacy Hysteria2 runtime directory removed on startup for clean upgrades (§7).
pub const LEGACY_HYSTERIA_RUNTIME_DIR: &str = "/Library/Application Support/AlwaysConnect-hysteria";

/// Same failure of the same proxy is logged once per 10 minutes (§117).
const REPEAT_WINDOW: Duration = Duration::from_secs(600);
const MAX_STDERR_LINE_BYTES: usize = 512;

#[derive(Default)]
pub(crate) struct Repeats(Mutex<HashMap<usize, (String, Instant, u64)>>);

impl Repeats {
    pub(crate) fn admit(&self, proxy: usize, reason: &str, now: Instant) -> Option<u64> {
        let mut seen = self.0.lock().unwrap();
        match seen.get_mut(&proxy) {
            Some((last, since, folded))
                if last == reason && now.duration_since(*since) < REPEAT_WINDOW =>
            {
                *folded += 1;
                None
            }
            Some(entry) => {
                let folded = if entry.0 == reason { entry.2 } else { 0 };
                *entry = (reason.to_owned(), now, 0);
                Some(folded)
            }
            None => {
                seen.insert(proxy, (reason.to_owned(), now, 0));
                Some(0)
            }
        }
    }
}

pub(super) static REPEATS: std::sync::LazyLock<Repeats> = std::sync::LazyLock::new(Repeats::default);

pub(super) fn random_hex(bytes: usize) -> std::io::Result<String> {
    let mut f = std::fs::File::open("/dev/urandom")?;
    let mut buf = vec![0u8; bytes];
    f.read_exact(&mut buf)?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

pub(super) fn free_loopback_ports(count: usize) -> std::io::Result<Vec<u16>> {
    // Hold listeners until all ports are reserved so two entrances never pick the same port.
    let mut listeners = Vec::with_capacity(count);
    let mut ports = Vec::with_capacity(count);
    for _ in 0..count {
        let l = crate::child_io::creation(|| TcpListener::bind((Ipv4Addr::LOCALHOST, 0)))?;
        ports.push(l.local_addr()?.port());
        listeners.push(l);
    }
    drop(listeners);
    Ok(ports)
}

/// Checks the bundled engine's code signature against this service's own certificate.
pub type Verifier = extern "C" fn(*const std::os::raw::c_char) -> bool;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileIdentity {
    dev: u64,
    ino: u64,
    size: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}

impl FileIdentity {
    fn of(meta: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        FileIdentity {
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.size(),
            mtime: (meta.mtime(), meta.mtime_nsec()),
            ctime: (meta.ctime(), meta.ctime_nsec()),
        }
    }
}

#[derive(Clone, Debug)]
struct BinaryConfig {
    path: PathBuf,
    verifier: Option<Verifier>,
    verified: Option<FileIdentity>,
    test_mode: bool,
}

static BINARY_CONFIG: OnceLock<Mutex<BinaryConfig>> = OnceLock::new();

fn binary_config() -> &'static Mutex<BinaryConfig> {
    BINARY_CONFIG.get_or_init(|| {
        Mutex::new(BinaryConfig {
            path: PathBuf::from(BUNDLED_BIN),
            verifier: None,
            verified: None,
            test_mode: false,
        })
    })
}

pub fn configure_binary(path: PathBuf, verifier: Option<Verifier>, test_mode: bool) {
    let mut cfg = binary_config().lock().unwrap();
    *cfg = BinaryConfig { path, verifier, verified: None, test_mode };
}

fn root_private_ancestors(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    path.ancestors()
        .skip(1)
        .filter(|p| !p.as_os_str().is_empty())
        .all(|dir| {
            std::fs::symlink_metadata(dir)
                .is_ok_and(|m| m.file_type().is_dir() && m.uid() == 0 && (m.mode() & 0o022) == 0)
        })
}

/// Resolves and verifies the bundled engine binary before execution (DESIGN §36.3, spec §6).
pub(super) fn resolve_verified_binary() -> Result<PathBuf, &'static str> {
    use std::os::unix::fs::MetadataExt;
    let mut cfg = binary_config().lock().unwrap();
    let is_root = unsafe { libc::geteuid() } == 0;
    if is_root && !cfg.test_mode {
        let meta = std::fs::symlink_metadata(&cfg.path)
            .map_err(|_| "未找到代理组件，请重新安装或更新后台服务")?;
        if !meta.file_type().is_file() || meta.uid() != 0 || (meta.mode() & 0o022) != 0 {
            return Err("代理组件权限异常，已拒绝启动");
        }
        if !root_private_ancestors(&cfg.path) {
            return Err("代理组件目录权限异常，已拒绝启动");
        }
        let identity = FileIdentity::of(&meta);
        if cfg.verified != Some(identity) {
            cfg.verified = None;
            let Some(verifier) = cfg.verifier else {
                return Err("未找到已验证签名的代理组件，请重新安装或更新后台服务");
            };
            let Ok(c_path) =
                std::ffi::CString::new(std::os::unix::ffi::OsStrExt::as_bytes(cfg.path.as_os_str()))
            else {
                return Err("代理组件路径无效");
            };
            if !verifier(c_path.as_ptr()) {
                return Err("代理组件签名不对，已拒绝启动，请重新安装或更新后台服务");
            }
            let after = std::fs::symlink_metadata(&cfg.path).map(|m| FileIdentity::of(&m));
            if after.ok() != Some(identity) {
                return Err("代理组件在检查时被改动，已拒绝启动");
            }
            cfg.verified = Some(identity);
        }
        return Ok(cfg.path.clone());
    }
    if cfg.path.is_file() {
        return Ok(cfg.path.clone());
    }
    #[cfg(any(test, feature = "test-stubs"))]
    if let Ok(env_path) = std::env::var("ALWAYSCONNECT_TEST_PROXY_ENGINE") {
        let p = PathBuf::from(env_path);
        if p.is_file() {
            return Ok(p);
        }
    }
    Err("未找到代理组件")
}

pub(super) fn resolve_nobody_with(
    is_root: bool,
    lookup: impl FnOnce() -> Option<(u32, u32)>,
) -> Result<Option<(u32, u32)>, &'static str> {
    if !is_root {
        return Ok(None);
    }
    match lookup() {
        Some((uid, gid)) if uid != 0 && gid != 0 => Ok(Some((uid, gid))),
        _ => Err("未找到 nobody 账号，已拒绝以 root 启动代理组件"),
    }
}

pub(super) fn nobody_ids() -> Result<Option<(u32, u32)>, &'static str> {
    let is_root = unsafe { libc::geteuid() } == 0;
    resolve_nobody_with(is_root, || {
        let pw = unsafe { libc::getpwnam(c"nobody".as_ptr()) };
        if pw.is_null() {
            return None;
        }
        Some(unsafe { ((*pw).pw_uid, (*pw).pw_gid) })
    })
}

/// Removes legacy per-run Hysteria2 config dirs left by older versions (spec §7).
pub fn clean_legacy_runtime_dir() {
    let dir = Path::new(LEGACY_HYSTERIA_RUNTIME_DIR);
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if entry.file_name().to_str().is_some_and(|n| n.starts_with("run-")) {
                let _ = std::fs::remove_dir_all(path);
            }
        }
    }
}

/// Spawns `alwaysconnect-proxy run -c stdin`, drops privileges in strict POSIX
/// order (`setgroups(0, NULL)` -> `setgid` -> `setuid` -> verify non-root) inside
/// `pre_exec`, feeds the JSON config via private pipe, and closes stdin.
pub(super) fn spawn_engine(
    bin: &Path,
    config_json: &str,
    as_nobody: Option<(u32, u32)>,
) -> std::io::Result<Child> {
    use std::os::unix::process::CommandExt;
    if unsafe { libc::geteuid() } == 0 && as_nobody.is_none() {
        return Err(std::io::Error::from_raw_os_error(libc::EPERM));
    }
    let mut cmd = Command::new(bin);
    cmd.args(["run", "-c", "stdin"])
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    if let Some((uid, gid)) = as_nobody {
        // Do NOT use Command::uid/gid: Rust executes setgid/setuid BEFORE
        // pre_exec, which would cause setgroups(0, NULL) to fail with EPERM.
        // Drop supplementary groups first while still root, then gid, then uid.
        unsafe {
            cmd.pre_exec(move || {
                if libc::setgroups(0, std::ptr::null()) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::setgid(gid) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::setuid(uid) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::geteuid() != uid || libc::getegid() != gid || libc::geteuid() == 0 {
                    return Err(std::io::Error::from_raw_os_error(libc::EPERM));
                }
                Ok(())
            });
        }
    }
    crate::reset_child_signals(&mut cmd);
    let mut child = crate::child_io::spawn(&mut cmd)?;
    if let Some(mut stdin) = child.stdin.take() {
        let write_res = stdin.write_all(config_json.as_bytes());
        drop(stdin);
        if let Err(err) = write_res {
            terminate_child(&mut child);
            return Err(err);
        }
    }
    Ok(child)
}

pub(super) fn terminate_child(child: &mut Child) {
    let pid = child.id() as i32;
    if pid > 0 {
        unsafe { libc::kill(pid, libc::SIGTERM) };
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if let Ok(Some(_)) = child.try_wait() {
            return;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

struct LeaseState {
    child: Option<Child>,
    exited: Option<std::process::ExitStatus>,
    #[cfg(target_os = "macos")]
    kq: Option<i32>,
}

struct LeaseActivity {
    active_streams: usize,
    retired: bool,
    last_idle_at: Instant,
}

/// RAII guard held by every active TCP stream, UDP association, and in-flight
/// probe referencing a managed engine generation. Keeps both draining old
/// generations alive and prevents the idle reaper from retiring an active child.
pub struct ActiveStreamGuard {
    lease: Arc<GenerationLease>,
}

impl Drop for ActiveStreamGuard {
    fn drop(&mut self) {
        let became_zero = {
            let mut act = self.lease.activity.lock().unwrap();
            act.active_streams = act.active_streams.saturating_sub(1);
            if act.active_streams == 0 {
                act.last_idle_at = Instant::now();
                true
            } else {
                false
            }
        };
        if became_zero {
            self.lease.notify_idle_state();
        }
    }
}

/// Holds a running engine child process alive while active streams reference it;
/// terminates and reaps the child as soon as the last reference is dropped.
/// Exit status is cached so status queries (`is_alive`) never swallow an exit
/// before the crash monitor observes `try_exited`.
pub struct GenerationLease {
    pub generation: u64,
    pid: i32,
    state: Mutex<LeaseState>,
    activity: Mutex<LeaseActivity>,
    on_idle: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl GenerationLease {
    pub(super) fn new(generation: u64, child: Child) -> Arc<Self> {
        let pid = child.id() as i32;
        Arc::new(GenerationLease {
            generation,
            pid,
            state: Mutex::new(LeaseState {
                child: Some(child),
                exited: None,
                #[cfg(target_os = "macos")]
                kq: None,
            }),
            activity: Mutex::new(LeaseActivity {
                active_streams: 0,
                retired: false,
                last_idle_at: Instant::now(),
            }),
            on_idle: Mutex::new(None),
        })
    }

    #[cfg(test)]
    pub(crate) fn dummy_for_test() -> Arc<Self> {
        Arc::new(GenerationLease {
            generation: 0,
            pid: 0,
            state: Mutex::new(LeaseState {
                child: None,
                exited: None,
                #[cfg(target_os = "macos")]
                kq: None,
            }),
            activity: Mutex::new(LeaseActivity {
                active_streams: 0,
                retired: false,
                last_idle_at: Instant::now(),
            }),
            on_idle: Mutex::new(None),
        })
    }

    pub fn pid(&self) -> i32 {
        self.pid
    }

    #[cfg(test)]
    pub(crate) fn active_streams(&self) -> usize {
        self.activity.lock().unwrap().active_streams
    }

    pub(super) fn touch_activity(&self) {
        self.activity.lock().unwrap().last_idle_at = Instant::now();
    }

    pub(super) fn set_on_idle(&self, cb: Arc<dyn Fn() + Send + Sync>) {
        *self.on_idle.lock().unwrap() = Some(cb);
    }

    fn notify_idle_state(&self) {
        let cb = self.on_idle.lock().unwrap().clone();
        if let Some(cb) = cb {
            cb();
        }
    }

    /// Acquires a stream guard without invoking `on_idle` (for callers that
    /// already hold `ManagerInner` and can update `idle_notify_epoch` directly).
    pub(super) fn try_acquire_stream_raw(self: &Arc<Self>) -> Option<(ActiveStreamGuard, bool)> {
        let mut act = self.activity.lock().unwrap();
        if act.retired {
            return None;
        }
        let was_zero = act.active_streams == 0;
        act.active_streams += 1;
        drop(act);
        Some((ActiveStreamGuard { lease: self.clone() }, was_zero))
    }

    /// Atomically acquires a stream guard only if this generation has NOT been
    /// retired for shutdown. Returns `None` once `try_retire_if_idle` or
    /// `mark_retired` has sealed this generation, eliminating the race between
    /// the Ready fast-path and idle termination.
    pub fn try_acquire_stream(self: &Arc<Self>) -> Option<ActiveStreamGuard> {
        let (guard, was_zero) = self.try_acquire_stream_raw()?;
        if was_zero {
            self.notify_idle_state();
        }
        Some(guard)
    }

    /// Atomically checks idle eligibility and seals `retired = true` in one
    /// critical section so no concurrent `try_acquire_stream` can slip in
    /// between checking zero streams and terminating the child.
    /// - `Ok(())`: zero active streams & idle >= `limit`; `retired` is now `true`.
    /// - `Err(None)`: at least one active stream is still open (wait on condvar).
    /// - `Err(Some(rem))`: zero active streams, wait `rem` until `limit`.
    pub(super) fn try_retire_if_idle(&self, limit: Duration) -> Result<(), Option<Duration>> {
        let mut act = self.activity.lock().unwrap();
        if act.retired {
            return Ok(());
        }
        if act.active_streams > 0 {
            return Err(None);
        }
        let elapsed = act.last_idle_at.elapsed();
        if elapsed >= limit {
            act.retired = true;
            Ok(())
        } else {
            Err(Some(limit.saturating_sub(elapsed)))
        }
    }

    pub(super) fn mark_retired(&self) {
        self.activity.lock().unwrap().retired = true;
    }

    fn poll_locked(st: &mut LeaseState) {
        if st.exited.is_some() {
            return;
        }
        if let Some(child) = st.child.as_mut() {
            if let Ok(Some(status)) = child.try_wait() {
                st.exited = Some(status);
                st.child = None;
            }
        }
    }

    pub(crate) fn is_alive(&self) -> bool {
        let mut st = self.state.lock().unwrap();
        Self::poll_locked(&mut st);
        (st.child.is_some() || self.pid == 0) && st.exited.is_none()
    }

    pub(super) fn try_exited(&self) -> Option<std::process::ExitStatus> {
        let mut st = self.state.lock().unwrap();
        Self::poll_locked(&mut st);
        st.exited
    }

    /// Wakes a waiting crash monitor without polling (0 Hz idle wakeups).
    pub(super) fn wake_monitor(&self) {
        #[cfg(target_os = "macos")]
        {
            let kq = self.state.lock().unwrap().kq;
            if let Some(fd) = kq {
                let trigger = libc::kevent {
                    ident: 1,
                    filter: libc::EVFILT_USER,
                    flags: 0,
                    fflags: libc::NOTE_TRIGGER,
                    data: 0,
                    udata: std::ptr::null_mut(),
                };
                unsafe {
                    libc::kevent(fd, &trigger, 1, std::ptr::null_mut(), 0, std::ptr::null());
                }
            }
        }
    }

    /// Blocks until the child process exits or `stop` becomes true, with 0 idle
    /// wakeups on macOS via kqueue `EVFILT_PROC` + `EVFILT_USER`.
    pub(super) fn wait_for_exit_or_stop(&self, stop: &std::sync::atomic::AtomicBool) {
        if stop.load(std::sync::atomic::Ordering::Acquire) || self.try_exited().is_some() {
            return;
        }
        #[cfg(target_os = "macos")]
        {
            if self.pid <= 0 {
                return;
            }
            let kq = unsafe { libc::kqueue() };
            if kq >= 0 {
                unsafe { libc::fcntl(kq, libc::F_SETFD, libc::FD_CLOEXEC) };
                let changes = [
                    libc::kevent {
                        ident: 1,
                        filter: libc::EVFILT_USER,
                        flags: libc::EV_ADD | libc::EV_CLEAR,
                        fflags: 0,
                        data: 0,
                        udata: std::ptr::null_mut(),
                    },
                    libc::kevent {
                        ident: self.pid as usize,
                        filter: libc::EVFILT_PROC,
                        flags: libc::EV_ADD | libc::EV_ONESHOT,
                        fflags: libc::NOTE_EXIT,
                        data: 0,
                        udata: std::ptr::null_mut(),
                    },
                ];
                // Register EVFILT_USER first so wake_monitor can always reach us.
                let _ = unsafe {
                    libc::kevent(kq, &changes[0], 1, std::ptr::null_mut(), 0, std::ptr::null())
                };
                self.state.lock().unwrap().kq = Some(kq);
                if !stop.load(std::sync::atomic::Ordering::Acquire) && self.try_exited().is_none() {
                    let rc = unsafe {
                        libc::kevent(kq, &changes[1], 1, std::ptr::null_mut(), 0, std::ptr::null())
                    };
                    if rc == 0 {
                        let mut event = std::mem::MaybeUninit::<libc::kevent>::uninit();
                        loop {
                            if stop.load(std::sync::atomic::Ordering::Acquire)
                                || self.try_exited().is_some()
                            {
                                break;
                            }
                            let n = unsafe {
                                libc::kevent(
                                    kq,
                                    std::ptr::null(),
                                    0,
                                    event.as_mut_ptr(),
                                    1,
                                    std::ptr::null(),
                                )
                            };
                            if n > 0 {
                                break;
                            }
                            if n < 0 {
                                let err = std::io::Error::last_os_error();
                                if err.kind() == std::io::ErrorKind::Interrupted {
                                    continue;
                                }
                                break;
                            }
                        }
                    }
                }
                self.state.lock().unwrap().kq = None;
                unsafe { libc::close(kq) };
                // Brief wait for child exit status to become reapable after NOTE_EXIT.
                let reap_deadline = Instant::now() + Duration::from_millis(500);
                while !stop.load(std::sync::atomic::Ordering::Acquire)
                    && self.try_exited().is_none()
                    && Instant::now() < reap_deadline
                {
                    std::thread::sleep(Duration::from_millis(10));
                }
                return;
            }
        }
        while !stop.load(std::sync::atomic::Ordering::Acquire) && self.try_exited().is_none() {
            std::thread::sleep(Duration::from_millis(250));
        }
    }

    pub(super) fn terminate_now(&self) {
        self.mark_retired();
        let mut child = {
            let mut st = self.state.lock().unwrap();
            st.child.take()
        };
        if let Some(mut c) = child.take() {
            terminate_child(&mut c);
            if let Ok(Some(status)) = c.try_wait() {
                self.state.lock().unwrap().exited = Some(status);
            }
        }
        self.wake_monitor();
    }
}

impl Drop for GenerationLease {
    fn drop(&mut self) {
        let mut st = self.state.lock().unwrap();
        if let Some(mut child) = st.child.take() {
            terminate_child(&mut child);
        }
    }
}

/// Maps bounded stderr output to a fixed plain-Chinese error class without
/// ever echoing credentials, URLs, or raw lines.
pub(super) fn classify_stderr_line(line: &str) -> Option<&'static str> {
    let lower = line.to_ascii_lowercase();
    if lower.contains("address already in use") {
        return Some("port-conflict");
    }
    if lower.contains("permission denied") || lower.contains("operation not permitted") {
        return Some("代理组件权限不足，无法启动");
    }
    if lower.contains("certificate sha256 mismatch")
        || lower.contains("x509:")
        || lower.contains("bad certificate")
        || lower.contains("reality verification failed")
    {
        return Some("证书对不上（服务端证书校验失败）");
    }
    if lower.contains("authentication failed") || lower.contains("unexpected status: 403") {
        return Some("认证失败（密码或凭据不对）");
    }
    if lower.contains("decode config") || lower.contains("validate config") {
        return Some("代理配置校验未通过");
    }
    None
}

/// Reads stderr line by line with bounded memory so the child can never block
/// on a full pipe, recording only mapped error classes.
pub(super) fn drain_stderr(
    stderr: std::process::ChildStderr,
    last_error: Arc<Mutex<Option<&'static str>>>,
) {
    std::thread::Builder::new()
        .name("ac-proxy-stderr".into())
        .spawn(move || {
            let mut reader = BufReader::new(stderr);
            let mut buf = Vec::with_capacity(MAX_STDERR_LINE_BYTES);
            loop {
                buf.clear();
                let mut take = reader.by_ref().take(MAX_STDERR_LINE_BYTES as u64);
                match take.read_until(b'\n', &mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        let line = String::from_utf8_lossy(&buf);
                        if let Some(mapped) = classify_stderr_line(&line) {
                            *last_error.lock().unwrap() = Some(mapped);
                        }
                    }
                }
            }
        })
        .ok();
}

/// Verifies every local SOCKS5 entrance: first confirms our exact child PID owns
/// the listening socket on `127.0.0.1:<port>` (so per-run random credentials are
/// never sent to a hijacked port), then completes an authenticated SOCKS5 greeting.
pub(super) fn verify_entrances_ready(
    lease: &GenerationLease,
    entrances: &[(u16, String, String)],
    last_error: &Mutex<Option<&'static str>>,
    timeout: Duration,
) -> Result<(), &'static str> {
    let child_pid = lease.pid();
    let deadline = Instant::now() + timeout;
    let mut confirmed = vec![false; entrances.len()];
    let mut poll_ms = 5u64;
    while Instant::now() < deadline {
        if lease.try_exited().is_some() {
            if let Some(err) = *last_error.lock().unwrap() {
                return Err(err);
            }
            return Err("代理组件意外退出");
        }
        let mut all_ok = true;
        for (i, (port, user, pass)) in entrances.iter().enumerate() {
            if confirmed[i] {
                continue;
            }
            // Confirm our spawned child owns the listening port BEFORE sending credentials.
            if child_pid > 0 && !crate::split_proxy::owner::owns_listener(child_pid, *port) {
                let others = crate::split_proxy::owner::listeners(*port);
                if others.iter().any(|&p| p != child_pid) {
                    return Err("port-conflict");
                }
                all_ok = false;
                continue;
            }
            let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, *port));
            if let Ok(mut stream) = crate::child_io::tcp_connect(&addr, Duration::from_millis(250)) {
                let _ = stream.set_read_timeout(Some(Duration::from_millis(400)));
                let _ = stream.set_write_timeout(Some(Duration::from_millis(400)));
                let auth = (user.clone(), pass.clone());
                if socks5_hello(&mut stream, Some(&auth)).is_ok() {
                    confirmed[i] = true;
                    continue;
                }
            }
            all_ok = false;
        }
        if all_ok {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(poll_ms));
        poll_ms = (poll_ms + 5).min(25);
    }
    if let Some(err) = *last_error.lock().unwrap() {
        return Err(err);
    }
    Err("代理组件启动超时")
}
