//! Private descriptor creation and child exec share one short critical section.
//! Never hold it during network IO, output draining or child wait.
use socket2::{Domain, Protocol, Socket, Type};
use std::io;
use std::net::{SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command};
use std::sync::Mutex;

#[derive(Default)]
struct Window {
    lock: Mutex<()>,
}
impl Window {
    fn within<T>(&self, body: impl FnOnce() -> T) -> T {
        let _guard = self.lock.lock().unwrap_or_else(|error| error.into_inner());
        body()
    }
}
static PROCESS_WINDOW: Window = Window {
    lock: Mutex::new(()),
};

// Callers must keep creation sections limited to descriptor initialization.
// No callbacks, name resolution, blocking accept, read or wait belong here.
pub(crate) fn creation<T>(body: impl FnOnce() -> T) -> T {
    PROCESS_WINDOW.within(body)
}
pub(crate) fn spawn(command: &mut Command) -> io::Result<Child> {
    PROCESS_WINDOW.within(|| command.spawn())
}
/// `Command::status`: the spawn shares the window, the wait does not.
pub(crate) fn status(command: &mut Command) -> io::Result<std::process::ExitStatus> {
    spawn(command)?.wait()
}

#[cfg(any(test, feature = "test-stubs"))]
static TEST_TOOL_ROOT: Mutex<Option<std::path::PathBuf>> = Mutex::new(None);

#[cfg(test)]
pub(crate) static TEST_TOOL_SERIAL: Mutex<()> = Mutex::new(());

#[cfg(test)]
pub(crate) struct TestToolGuard {
    _serial: std::sync::MutexGuard<'static, ()>,
}

#[cfg(test)]
impl TestToolGuard {
    pub(crate) fn install(root: std::path::PathBuf) -> Self {
        let serial = TEST_TOOL_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        assert!(set_test_tool_root(Some(root)));
        Self { _serial: serial }
    }
}

#[cfg(test)]
impl Drop for TestToolGuard {
    fn drop(&mut self) {
        let _ = set_test_tool_root(None);
    }
}

#[cfg(any(test, feature = "test-stubs"))]
fn resolve_system_tool_with(
    default_path: &str,
    is_root: bool,
    test_root: Option<&std::path::Path>,
) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    if is_root {
        return PathBuf::from(default_path);
    }
    let Some(root) = test_root.filter(|value| !value.as_os_str().is_empty()) else {
        return PathBuf::from(default_path);
    };
    let Some(name) = Path::new(default_path).file_name() else {
        return PathBuf::from(default_path);
    };
    let candidate = root.join(name);
    if std::fs::metadata(&candidate)
        .is_ok_and(|meta| meta.is_file() && (meta.permissions().mode() & 0o111) != 0)
    {
        return candidate;
    }
    PathBuf::from(default_path)
}

/// Explicitly registers a scratch tool directory in test builds only
/// (`#[cfg(any(test, feature = "test-stubs"))]`, DESIGN §145.2).
/// Never reads environment variables and refuses to activate when running as root.
#[cfg(any(test, feature = "test-stubs"))]
pub(crate) fn set_test_tool_root(root: Option<std::path::PathBuf>) -> bool {
    if unsafe { libc::geteuid() == 0 || libc::getuid() == 0 } {
        return false;
    }
    *TEST_TOOL_ROOT.lock().unwrap_or_else(|e| e.into_inner()) = root;
    true
}

/// Resolves a system utility (`/sbin/route`, `/usr/sbin/scutil`, `/sbin/ifconfig`,
/// `/usr/sbin/netstat`, `/sbin/pfctl`). In production builds (without the
/// `test-stubs` feature), this unconditionally returns `default_path`.
#[cfg(not(any(test, feature = "test-stubs")))]
pub(crate) fn system_tool(default_path: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(default_path)
}

#[cfg(any(test, feature = "test-stubs"))]
pub(crate) fn system_tool(default_path: &str) -> std::path::PathBuf {
    let is_root = unsafe { libc::geteuid() == 0 || libc::getuid() == 0 };
    if is_root {
        return std::path::PathBuf::from(default_path);
    }
    let root = TEST_TOOL_ROOT.lock().unwrap_or_else(|e| e.into_inner()).clone();
    resolve_system_tool_with(default_path, false, root.as_deref())
}
/// Runs a short-lived system command (`pfctl`, `route`, `scutil`) with a hard
/// wall-clock budget, draining stdout/stderr concurrently and killing + reaping
/// the child on timeout so a stuck tool never wedges a session lock (§141).
pub(crate) fn run_bounded(
    command: &mut Command,
    input: Option<&[u8]>,
    limit: std::time::Duration,
) -> io::Result<std::process::Output> {
    use std::io::{Read, Write};
    use std::process::Stdio;
    const CAP: u64 = 512 * 1024;
    command
        .stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = spawn(command)?;
    let stdin = std::sync::Mutex::new(child.stdin.take());
    let stdout_pipe = std::sync::Mutex::new(child.stdout.take());
    let stderr_pipe = std::sync::Mutex::new(child.stderr.take());
    let deadline = std::time::Instant::now() + limit;
    fn read_pipe(pipe: Option<impl Read>) -> Vec<u8> {
        let mut bytes = Vec::new();
        if let Some(pipe) = pipe {
            let _ = pipe.take(CAP).read_to_end(&mut bytes);
        }
        bytes
    }
    // Without a helper thread each pipe is served here instead: routes and DNS
    // must still be restorable when no thread can start (§169).
    let write = || match (stdin.lock().unwrap().take(), input) {
        (Some(mut pipe), Some(bytes)) => pipe.write_all(bytes),
        _ => Ok(()),
    };
    let read_out = || read_pipe(stdout_pipe.lock().unwrap().take());
    let read_err = || read_pipe(stderr_pipe.lock().unwrap().take());
    std::thread::scope(|scope| {
        let writer = input.map(|_| crate::threads::start_scoped(scope, "ac-tool-in", write).map_err(|_| write()));
        let out = crate::threads::start_scoped(scope, "ac-tool-out", read_out);
        let err = crate::threads::start_scoped(scope, "ac-tool-err", read_err);
        let status = loop {
            match child.try_wait()? {
                Some(status) => break Ok(status),
                None if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                None => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Err(io::Error::new(io::ErrorKind::TimedOut, "command timed out"));
                }
            }
        };
        let status = status?;
        if let Some(writer) = writer {
            let written = match writer {
                Ok(writer) => writer.join().map_err(|_| io::Error::other("command stdin writer failed"))?,
                Err(written) => written,
            };
            if status.success() {
                written?;
            }
        }
        let stdout = out.map_or_else(|_| read_out(), |out| out.join().unwrap_or_default());
        let stderr = err.map_or_else(|_| read_err(), |err| err.join().unwrap_or_default());
        Ok(std::process::Output { status, stdout, stderr })
    })
}
/// `Command::output` with stdin closed and both outputs captured. The spawn
/// shares the window; reading the pipes and waiting happen after it.
#[cfg(test)]
pub(crate) fn output(command: &mut Command) -> io::Result<std::process::Output> {
    command.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
    spawn(command)?.wait_with_output()
}
/// A TCP connection whose descriptor is created inside the window. The
/// connect is network IO and runs outside it.
pub(crate) fn tcp_connect(address: &SocketAddr, timeout: std::time::Duration) -> io::Result<TcpStream> {
    tcp_connect_bound(address, timeout, None)
}

/// Like `tcp_connect`, optionally binding the IPv4 socket to `bind_if`
/// (macOS `IP_BOUND_IF`, used when a native TCP proxy routes via the VPN tunnel).
pub(crate) fn tcp_connect_bound(
    address: &SocketAddr,
    timeout: std::time::Duration,
    bind_if: Option<&str>,
) -> io::Result<TcpStream> {
    let socket = socket(Domain::for_address(*address), Type::STREAM, Some(Protocol::TCP))?;
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    socket.set_nosigpipe(true)?;
    if let Some(name) = bind_if {
        bind_socket_interface(&socket, name)?;
    }
    socket.connect_timeout(&(*address).into(), timeout)?;
    Ok(socket.into())
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
pub(crate) fn bind_socket_interface(socket: &Socket, name: &str) -> io::Result<()> {
    let c = std::ffi::CString::new(name).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid interface name"))?;
    let index = unsafe { libc::if_nametoindex(c.as_ptr()) };
    if index == 0 {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("interface {name} not found")));
    }
    let idx = index as libc::c_uint;
    let rc = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_IP,
            libc::IP_BOUND_IF,
            (&idx as *const libc::c_uint).cast(),
            std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
        )
    };
    if rc != 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

#[cfg(not(any(target_os = "macos", target_os = "ios")))]
pub(crate) fn bind_socket_interface(_socket: &Socket, _name: &str) -> io::Result<()> {
    Ok(())
}
/// Wait only for in-progress exec handoffs after closing a private descriptor.
/// CLOEXEC removes transient fork copies at exec, not at the parent's close.
/// New spawns cannot copy a descriptor the parent has already closed.
/// `spawn` returns when exec closes its own pipe, so the child may still be
/// dropping other copies: rebinding a port allows a few milliseconds (§54.7).
pub(crate) fn after_close() {
    PROCESS_WINDOW.within(|| ());
}
pub(crate) fn socket(domain: Domain, kind: Type, protocol: Option<Protocol>) -> io::Result<Socket> {
    creation(|| Socket::new(domain, kind, protocol))
}
fn cloexec(fd: i32) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
pub(crate) fn raw_socket(domain: i32, kind: i32, protocol: i32) -> io::Result<OwnedFd> {
    creation(|| {
        let fd = unsafe { libc::socket(domain, kind, protocol) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        cloexec(fd)?;
        Ok(owned)
    })
}
pub(crate) fn pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    creation(|| {
        let mut fds = [-1; 2];
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let (read, write) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
        cloexec(read.as_raw_fd())?;
        cloexec(write.as_raw_fd())?;
        Ok((read, write))
    })
}
pub(crate) fn udp_bind(address: SocketAddrV4) -> io::Result<UdpSocket> {
    creation(|| UdpSocket::bind(address))
}
/// The listener must already be nonblocking; accept only creates the new FD.
pub(crate) fn accept(listener: &TcpListener) -> io::Result<(TcpStream, SocketAddr)> {
    creation(|| listener.accept())
}
pub(crate) fn unix_pair() -> io::Result<(UnixStream, UnixStream)> {
    creation(UnixStream::pair)
}
/// Room for the connections this service allows (256 proxied ones and 256 UDP
/// flows, up to four descriptors each) and for DNS, pfctl and route besides.
/// launchd starts a daemon with 256. Returns the limit in force.
pub fn raise_file_limit() -> u64 {
    const WANTED: libc::rlim_t = 8192;
    let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 { return 0; }
    if limit.rlim_cur < WANTED {
        let raised = libc::rlimit { rlim_cur: WANTED.min(limit.rlim_max), rlim_max: limit.rlim_max };
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raised) } == 0 { limit = raised; }
    }
    limit.rlim_cur as u64
}

#[no_mangle]
pub extern "C" fn ac_raise_file_limit() -> u64 { raise_file_limit() }

pub(crate) fn duplicate(fd: i32) -> io::Result<OwnedFd> {
    let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if duplicate < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(duplicate) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// §169: routes and DNS stay restorable when no helper thread can start.
    #[test]
    fn bounded_commands_work_when_no_helper_thread_starts() {
        for name in ["ac-tool-in", "ac-tool-out", "ac-tool-err"] { crate::threads::fail_next(name, usize::MAX); }
        let limit = std::time::Duration::from_secs(5);
        let mut script = Command::new("/bin/sh");
        script.args(["-c", "/bin/cat; echo problem >&2"]);
        let out = run_bounded(&mut script, Some(b"remove State:/x\n"), limit).unwrap();
        assert!(out.status.success());
        assert_eq!(out.stdout, b"remove State:/x\n");
        assert_eq!(out.stderr, b"problem\n");
        let started = std::time::Instant::now();
        let hung = run_bounded(Command::new("/bin/sleep").arg("30"), None, std::time::Duration::from_millis(200));
        assert_eq!(hung.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < limit, "still bounded");
    }

    /// DESIGN §54.6: a child started outside the window can inherit a socket
    /// that another thread is still marking close-on-exec, and then hold its
    /// port for as long as the child lives. Every child process in this crate
    /// (tests included) and every descriptor made by running code goes through
    /// this module. Test modules may still open their own scratch sockets.
    #[test]
    fn every_child_and_descriptor_goes_through_the_window() {
        const SPAWNS: [&str; 3] = [".spawn()", ".output()", ".status()"];
        const CREATES: [&str; 13] = [
            "UdpSocket::bind(", "TcpListener::bind(", "TcpStream::connect(", "TcpStream::connect_timeout(",
            "UnixStream::connect(", "UnixListener::bind(", "UnixStream::pair(", "Socket::new(", "Socket::pair(",
            "libc::socket(", "libc::pipe(", "libc::socketpair(", ".accept()",
        ];
        fn walk(dir: &std::path::Path, files: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() { walk(&path, files) } else if path.extension().is_some_and(|e| e == "rs") { files.push(path) }
            }
        }
        let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        walk(&source, &mut files);
        let mut offenders = Vec::new();
        for path in files {
            let relative = path.strip_prefix(&source).unwrap();
            // The gate binary is its own process; this module is the one place allowed.
            if relative.starts_with("bin") || relative == std::path::Path::new("child_io.rs") { continue; }
            let text = std::fs::read_to_string(&path).unwrap();
            let lines: Vec<&str> = text.lines().collect();
            let mut in_test = relative.file_name().unwrap().to_string_lossy().ends_with("tests.rs");
            for (index, raw) in lines.iter().enumerate() {
                let trimmed = raw.trim_start();
                if trimmed.starts_with("#[cfg(") && trimmed.contains("test")
                    && lines.get(index + 1).is_some_and(|next| next.trim_start().split_whitespace().any(|word| word == "mod")) {
                    in_test = true;
                }
                let code = raw.split("//").next().unwrap();
                if code.contains("child_io::") || code.contains("creation(") { continue; }
                let spawn = SPAWNS.iter().any(|token| code.contains(token));
                let create = !in_test && CREATES.iter().any(|token| code.contains(token));
                if spawn || create {
                    offenders.push(format!("{}:{}: {}", relative.display(), index + 1, raw.trim()));
                }
            }
        }
        assert!(offenders.is_empty(),
            "start children and create descriptors through child_io (spawn, status, output, creation, tcp_connect):\n{}",
            offenders.join("\n"));
    }
    use std::io::Read;
    use std::net::UdpSocket;
    use std::os::fd::AsRawFd;
    use std::process::Stdio;
    use std::sync::{mpsc, Arc};
    use std::time::Duration;

    fn lifetime_test_socket() -> UdpSocket {
        // Keep the port-free assertion out of the default client ephemeral
        // ranges and the DNS harness's listener range. A concurrent DNS client
        // must not claim the just-closed port before this test can rebind it.
        let seed = std::process::id() as usize % 2000;
        for offset in 0..2000 {
            let port = (30000 + (seed + offset) % 2000) as u16;
            match udp_bind(SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, port)) {
                Ok(socket) => return socket,
                Err(error) if error.kind() == io::ErrorKind::AddrInUse => continue,
                Err(error) => panic!("cannot reserve descriptor-lifetime test socket: {error}"),
            }
        }
        panic!("no available descriptor-lifetime test port");
    }

    #[test]
    fn exec_waits_until_a_registered_creation_finishes() {
        let window = Arc::new(Window::default());
        let creator_window = window.clone();
        let (entered, ready) = mpsc::channel();
        let (finish, release) = mpsc::channel();
        let creator = std::thread::spawn(move || {
            creator_window.within(|| {
                let socket = lifetime_test_socket();
                entered.send(socket.local_addr().unwrap()).unwrap();
                release.recv().unwrap();
                socket
            })
        });
        let address = ready.recv_timeout(Duration::from_secs(2)).unwrap();
        let (spawned, child_rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            window.within(|| {
                let mut command = Command::new("/bin/sleep");
                command
                    .arg("5")
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                crate::reset_child_signals(&mut command);
                spawned.send(spawn(&mut command).unwrap()).unwrap();
            })
        });
        let early = child_rx.recv_timeout(Duration::from_millis(150)).ok();
        let blocked = early.is_none();
        finish.send(()).unwrap();
        let socket = creator.join().unwrap();
        let mut child =
            early.unwrap_or_else(|| child_rx.recv_timeout(Duration::from_secs(2)).unwrap());
        drop(socket);
        after_close();
        // exec may still be closing the child's copy (DESIGN §54.7); a copy
        // that survived exec would hold the port for the child's 5 seconds.
        let deadline = std::time::Instant::now() + Duration::from_secs(1);
        let rebound = loop {
            let rebound = creation(|| UdpSocket::bind(address));
            if rebound.is_ok() || std::time::Instant::now() >= deadline { break rebound; }
            std::thread::sleep(Duration::from_millis(1));
        };
        child.kill().unwrap();
        child.wait().unwrap();
        worker.join().unwrap();
        assert!(
            blocked,
            "a child exec must not overlap a registered descriptor creation"
        );
        assert!(
            rebound.is_ok(),
            "closing the parent socket must free its port while the unrelated child lives: {rebound:?}"
        );
    }

    #[test]
    fn private_pipe_writer_does_not_escape_into_a_child() {
        let (read, write) = pipe().unwrap();
        let flags = unsafe { libc::fcntl(read.as_raw_fd(), libc::F_GETFL) };
        assert_eq!(
            unsafe { libc::fcntl(read.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) },
            0
        );
        let mut command = Command::new("/bin/sleep");
        command
            .arg("5")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child = spawn(&mut command).unwrap();
        drop(write);
        after_close();
        let result = std::fs::File::from(read).read(&mut [0u8; 1]);
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(
            matches!(result, Ok(0)),
            "a child must not keep a private pipe alive: {result:?}"
        );
    }
    #[test]
    fn explicit_standard_streams_and_spawn_errors_keep_working() {
        use std::io::Write;
        let mut command = Command::new("/bin/sh");
        command
            .args([
                "-c",
                "IFS= read -r value; printf '%s' \"$value\"; printf 'diagnostic' >&2",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        crate::reset_child_signals(&mut command);
        let mut child = spawn(&mut command).unwrap();
        // The child is still waiting for input: creation must already work.
        let extra = pipe().unwrap();
        drop(extra);
        child
            .stdin
            .take()
            .unwrap()
            .write_all(b"fixture-input\n")
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, b"fixture-input");
        assert_eq!(output.stderr, b"diagnostic");
        let mut missing = Command::new(std::env::temp_dir().join(format!(
            "alwaysconnect-missing-executable-{}",
            std::process::id()
        )));
        assert_eq!(
            spawn(&mut missing).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        drop(pipe().unwrap());
    }

    #[test]
    fn duplex_and_duplicate_do_not_escape_into_a_child() {
        let (mut read, write) = unix_pair().unwrap();
        read.set_nonblocking(true).unwrap();
        let duplicate = duplicate(write.as_raw_fd()).unwrap();
        let mut command = Command::new("/bin/sleep");
        command
            .arg("5")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child = spawn(&mut command).unwrap();
        drop(write);
        drop(duplicate);
        after_close();
        let result = read.read(&mut [0; 1]);
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(
            matches!(result, Ok(0)),
            "unrelated exec must not keep a duplex peer alive: {result:?}"
        );
        assert!(self::duplicate(-1).is_err());
    }

    #[test]
    fn the_service_has_room_for_every_connection_it_allows() {
        assert!(raise_file_limit() >= 4096);
        assert!(raise_file_limit() >= 4096, "asking again keeps it");
    }

    #[test]
    fn run_bounded_kills_slow_child_within_limit() {
        let started = std::time::Instant::now();
        let mut command = Command::new("/bin/sleep");
        command.arg("5");
        let err = run_bounded(&mut command, None, std::time::Duration::from_millis(200))
            .expect_err("slow child must time out");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < std::time::Duration::from_secs(1),
            "bounded run took {:?}", started.elapsed());
    }

    #[test]
    fn system_tool_ignores_override_as_root_and_resolves_non_root_executable() {
        use std::os::unix::fs::PermissionsExt;
        let _serial = TEST_TOOL_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let stub = dir.path().join("route");
        std::fs::write(&stub, "#!/bin/sh\nexit 0\n").unwrap();
        // Non-executable file is ignored even when non-root.
        assert_eq!(
            resolve_system_tool_with("/sbin/route", false, Some(dir.path())),
            std::path::PathBuf::from("/sbin/route")
        );
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
        // Root MUST ignore any registered test tool root even when executable stub exists.
        assert_eq!(
            resolve_system_tool_with("/sbin/route", true, Some(dir.path())),
            std::path::PathBuf::from("/sbin/route")
        );
        // Non-root resolves the explicitly registered executable stand-in.
        assert_eq!(
            resolve_system_tool_with("/sbin/route", false, Some(dir.path())),
            stub
        );
        // Default state with no explicit registration returns hardcoded path.
        assert!(set_test_tool_root(None));
        assert_eq!(system_tool("/sbin/route"), std::path::PathBuf::from("/sbin/route"));
        // Explicit opt-in enables stand-in resolution, clearing disables it.
        assert!(set_test_tool_root(Some(dir.path().to_path_buf())));
        assert_eq!(system_tool("/sbin/route"), stub);
        assert!(set_test_tool_root(None));
        assert_eq!(system_tool("/sbin/route"), std::path::PathBuf::from("/sbin/route"));
    }
}
