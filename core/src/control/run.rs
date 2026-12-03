//! Bounded test execution. The CLI supplies its existing control transport;
//! this module owns the order of operations and recovery deadlines.

use std::ffi::{CStr, CString, OsStr};
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, Instant};

pub(crate) const USAGE: &str =
    "run [--max-offline 150] [--probe https://www.apple.com] [--timeout 300] -- <命令…>";
const DEFAULT_PROBE: &str = "https://www.apple.com";
const PROBE_TIMEOUT: Duration = Duration::from_secs(4);
const RETRY_INTERVAL: Duration = Duration::from_secs(3);

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct RunError {
    pub exit_code: i32,
    pub message: String,
}

#[derive(Debug)]
pub(crate) struct RunOptions<'a> {
    max_offline: Duration,
    timeout: Duration,
    probe: &'a str,
    command: &'a [String],
}

impl<'a> RunOptions<'a> {
    pub(crate) fn parse(args: &'a [String]) -> Result<Self, RunError> {
        let usage = |message: &str| RunError {
            exit_code: 2,
            message: format!("{message}\n用法：{USAGE}"),
        };
        let mut max_offline = None;
        let mut timeout = None;
        let mut probe = None;
        let mut args = args.iter();
        let seconds = |value: &str| {
            value
                .parse::<u32>()
                .ok()
                .filter(|seconds| *seconds > 0)
                .map(|seconds| Duration::from_secs(u64::from(seconds)))
                .ok_or_else(|| usage("时限必须是正整数秒。"))
        };
        while let Some(flag) = args.next() {
            if flag == "--" {
                let command = args.as_slice();
                if command.first().is_none_or(String::is_empty) {
                    return Err(usage("请在 -- 后指定测试命令。"));
                }
                return Ok(Self {
                    max_offline: max_offline.unwrap_or(Duration::from_secs(150)),
                    timeout: timeout.unwrap_or(Duration::from_secs(300)),
                    probe: probe.unwrap_or(DEFAULT_PROBE),
                    command,
                });
            }
            let value = args.next().ok_or_else(|| usage("命令选项缺少值。"))?;
            match flag.as_str() {
                "--max-offline" if max_offline.is_none() => max_offline = Some(seconds(value)?),
                "--timeout" if timeout.is_none() => timeout = Some(seconds(value)?),
                "--probe" if probe.is_none() => {
                    let authority = value
                        .strip_prefix("https://")
                        .and_then(|rest| rest.split(['/', '?', '#']).next())
                        .filter(|host| !host.is_empty() && !host.contains('@'));
                    if authority.is_none()
                        || value.chars().any(|c| c.is_whitespace() || c.is_control())
                    {
                        return Err(usage("探测地址必须是没有账号密码的 HTTPS URL。"));
                    }
                    probe = Some(value.as_str());
                }
                _ => return Err(usage("不支持或重复的 run 选项。")),
            }
        }
        Err(usage("请用 -- 分隔 run 选项与测试命令。"))
    }
}

pub(crate) trait RunBackend {
    type Lease;

    fn export_snapshot(&mut self, path: &Path) -> Result<(), RunError>;
    fn arm(&mut self, duration: Duration) -> Result<Self::Lease, RunError>;
    fn run_child(&mut self, command: &[String], deadline: Instant) -> Result<i32, RunError>;
    fn import_snapshot(&mut self, path: &Path, budget: Duration) -> Result<(), RunError>;
    fn probe(&mut self, url: &str, budget: Duration) -> bool;
    fn recover(&mut self, budget: Duration) -> Result<(), RunError>;
    fn disarm(&mut self, lease: Self::Lease) -> Result<(), RunError>;

    fn now(&self) -> Instant {
        Instant::now()
    }

    fn pause(&mut self, duration: Duration) {
        std::thread::sleep(duration);
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct RunOutcome {
    pub exit_code: i32,
    pub warnings: Vec<String>,
}

pub(crate) fn run(
    options: &RunOptions<'_>,
    backend: &mut impl RunBackend,
) -> Result<RunOutcome, RunError> {
    let mut snapshot = Snapshot::new().map_err(|error| RunError {
        exit_code: 1,
        message: format!("无法创建本机配置快照目录：{error}"),
    })?;
    backend.export_snapshot(&snapshot.path)?;
    snapshot.check().map_err(|error| RunError {
        exit_code: 1,
        message: format!("未取得可用的本机配置快照：{error}"),
    })?;

    let armed_at = backend.now();
    let lease_duration = options.timeout + options.max_offline;
    let lease = backend.arm(lease_duration)?;
    let child = backend.run_child(options.command, armed_at + options.timeout);
    let deadline = (backend.now() + options.max_offline).min(armed_at + lease_duration);
    let mut warnings = Vec::new();
    let exit_code = child.unwrap_or_else(|error| {
        warnings.push(error.message);
        error.exit_code
    });

    let remaining = deadline.saturating_duration_since(backend.now());
    if let Err(error) = backend.import_snapshot(&snapshot.path, remaining) {
        warnings.push(format!(
            "设置回滚失败：{}。快照保留在 {}，可用 config import <文件> --snapshot 恢复。",
            error.message,
            snapshot.path.display()
        ));
        snapshot.preserve = true;
    }

    let mut needs_recovery = true;
    let mut recovery_error = None;
    loop {
        let remaining = deadline.saturating_duration_since(backend.now());
        if remaining.is_zero() {
            warnings.push("未能确认外网恢复，已保留系统断网兜底。".into());
            if let Some(RunError { message, .. }) = recovery_error {
                warnings.push(format!("恢复网络失败：{message}"));
            }
            break;
        }
        let probe_budget = if needs_recovery {
            remaining / 2
        } else {
            remaining
        };
        if backend.probe(options.probe, probe_budget.min(PROBE_TIMEOUT)) {
            if let Err(error) = backend.disarm(lease) {
                warnings.push(format!("无法撤销系统断网兜底：{}", error.message));
            }
            break;
        }
        let remaining = deadline.saturating_duration_since(backend.now());
        if needs_recovery && !remaining.is_zero() {
            recovery_error = backend.recover(remaining / 2).err();
            if recovery_error.is_none() {
                needs_recovery = false;
                continue;
            }
        }
        let remaining = deadline.saturating_duration_since(backend.now());
        backend.pause(remaining.min(RETRY_INTERVAL));
    }
    Ok(RunOutcome {
        exit_code,
        warnings,
    })
}

struct Snapshot {
    directory: PathBuf,
    path: PathBuf,
    preserve: bool,
}

impl Snapshot {
    fn new() -> io::Result<Self> {
        let template = fs::canonicalize(std::env::temp_dir())?.join("alwaysconnect-run-XXXXXX");
        let mut bytes = CString::new(template.as_os_str().as_bytes())?.into_bytes_with_nul();
        // mkdtemp atomically creates a private directory with mode 0700.
        let directory = unsafe { libc::mkdtemp(bytes.as_mut_ptr().cast()) };
        if directory.is_null() {
            return Err(io::Error::last_os_error());
        }
        let path = unsafe { CStr::from_ptr(directory) };
        let directory = PathBuf::from(OsStr::from_bytes(path.to_bytes()));
        Ok(Self {
            path: directory.join("snapshot.json"),
            directory,
            preserve: false,
        })
    }

    fn check(&self) -> io::Result<()> {
        let file = fs::symlink_metadata(&self.path)?;
        if !file.is_file()
            || file.uid() != unsafe { libc::geteuid() }
            || file.mode() & 0o777 != 0o600
            || file.len() == 0
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "配置快照必须是权限 0600 的本机文件",
            ));
        }
        Ok(())
    }
}

impl Drop for Snapshot {
    fn drop(&mut self) {
        if !self.preserve {
            let _ = fs::remove_file(&self.path);
            let _ = fs::remove_dir(&self.directory);
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ChildOutcome {
    Exited(i32),
    TimedOut,
    Interrupted(i32),
}

static INTERRUPTED: AtomicI32 = AtomicI32::new(0);

extern "C" fn record_interrupt(signal: libc::c_int) {
    let _ = INTERRUPTED.compare_exchange(0, signal, Ordering::Relaxed, Ordering::Relaxed);
}

/// Installed only in the dedicated CLI process. The first interruption ends
/// the test, while the CLI stays alive to finish its bounded recovery work.
pub(crate) struct Interrupts(Vec<(libc::c_int, libc::sigaction)>);

impl Interrupts {
    pub(crate) fn install() -> io::Result<Self> {
        INTERRUPTED.store(0, Ordering::Relaxed);
        let mut installed = Self(Vec::new());
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = record_interrupt as *const () as libc::sighandler_t;
        action.sa_flags = libc::SA_RESTART;
        unsafe { libc::sigemptyset(&mut action.sa_mask) };
        for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            let mut previous = unsafe { std::mem::zeroed() };
            if unsafe { libc::sigaction(signal, &action, &mut previous) } != 0 {
                return Err(io::Error::last_os_error());
            }
            installed.0.push((signal, previous));
        }
        Ok(installed)
    }

    pub(crate) fn pending(&self) -> Option<i32> {
        let signal = INTERRUPTED.load(Ordering::Relaxed);
        (signal != 0).then_some(signal)
    }
}

impl Drop for Interrupts {
    fn drop(&mut self) {
        for (signal, previous) in &self.0 {
            unsafe { libc::sigaction(*signal, previous, std::ptr::null_mut()) };
        }
    }
}

/// The test and its ordinary descendants share a process group. Stop that
/// group before the next stage so a surviving script cannot race the rollback.
pub(crate) fn run_command(
    command: &mut Command,
    deadline: Instant,
    mut interrupt: impl FnMut() -> Option<i32>,
) -> io::Result<ChildOutcome> {
    if let Some(signal) = interrupt() {
        return Ok(ChildOutcome::Interrupted(signal));
    }
    if deadline <= Instant::now() {
        return Ok(ChildOutcome::TimedOut);
    }
    command.process_group(0);
    crate::reset_child_signals(command);
    let mut child = crate::child_io::spawn(command)?;
    let pid = child.id() as libc::pid_t;
    let reason = loop {
        if let Some(signal) = interrupt() {
            break Ok(Some(ChildOutcome::Interrupted(signal)));
        }
        // Observe exit without reaping. The group's PID must stay reserved
        // until after the signal so that it cannot hit a newly reused PID.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let status = unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if status < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if error.raw_os_error() == Some(libc::ECHILD) {
                return Err(error);
            }
            break Err(error);
        }
        if unsafe { info.si_pid() } == pid {
            break Ok(None);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break Ok(Some(ChildOutcome::TimedOut));
        }
        std::thread::sleep(remaining.min(Duration::from_millis(50)));
    };
    unsafe { libc::kill(-pid, libc::SIGKILL) };
    let status = child.wait()?;
    Ok(reason?.unwrap_or_else(|| {
        ChildOutcome::Exited(
            status
                .code()
                .unwrap_or_else(|| 128 + status.signal().unwrap_or(0)),
        )
    }))
}

pub(crate) fn probe_https(url: &str, budget: Duration) -> bool {
    let limit = format!("{:.3}", budget.as_secs_f64());
    let mut probe = Command::new("/usr/bin/curl");
    probe
        .args([
            "-q",
            "--globoff",
            "--proto",
            "=https",
            "--noproxy",
            "*",
            "--silent",
            "--fail",
        ])
        .args(["--connect-timeout", &limit, "--max-time", &limit, "--", url])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    matches!(
        run_command(&mut probe, Instant::now() + budget, || None),
        Ok(ChildOutcome::Exited(0))
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::io::{Read, Write};
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::net::UnixStream;

    struct Stub {
        events: Vec<&'static str>,
        clock: Instant,
        path: PathBuf,
        probes: VecDeque<bool>,
        export_error: Option<RunError>,
        arm_error: Option<RunError>,
        child: Result<i32, RunError>,
        import_error: Option<RunError>,
        recover_failures: usize,
    }

    impl Default for Stub {
        fn default() -> Self {
            Self {
                events: Vec::new(),
                clock: Instant::now(),
                path: PathBuf::new(),
                probes: VecDeque::from([true]),
                export_error: None,
                arm_error: None,
                child: Ok(0),
                import_error: None,
                recover_failures: 0,
            }
        }
    }

    impl RunBackend for Stub {
        type Lease = u64;

        fn export_snapshot(&mut self, path: &Path) -> Result<(), RunError> {
            self.events.push("export");
            assert_eq!(
                fs::metadata(path.parent().unwrap()).unwrap().mode() & 0o777,
                0o700
            );
            self.path = path.into();
            if let Some(error) = self.export_error.take() {
                return Err(error);
            }
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .unwrap();
            file.write_all(b"{\"v\":1,\"test\":false}").unwrap();
            Ok(())
        }

        fn arm(&mut self, duration: Duration) -> Result<u64, RunError> {
            self.events.push("arm");
            assert_eq!(duration, Duration::from_secs(450));
            self.arm_error.take().map_or(Ok(42), Err)
        }

        fn run_child(&mut self, command: &[String], deadline: Instant) -> Result<i32, RunError> {
            self.events.push("child");
            assert_eq!(command, ["/bin/false", "--child-option"]);
            assert_eq!(deadline - self.clock, Duration::from_secs(300));
            std::mem::replace(&mut self.child, Ok(0))
        }

        fn import_snapshot(&mut self, path: &Path, budget: Duration) -> Result<(), RunError> {
            self.events.push("import");
            assert_eq!(path, self.path);
            assert_eq!(fs::read(path).unwrap(), b"{\"v\":1,\"test\":false}");
            assert_eq!(budget, Duration::from_secs(150));
            self.import_error.take().map_or(Ok(()), Err)
        }

        fn probe(&mut self, url: &str, budget: Duration) -> bool {
            self.events.push("probe");
            assert_eq!(url, DEFAULT_PROBE);
            assert!(!budget.is_zero() && budget <= PROBE_TIMEOUT);
            self.clock += budget;
            self.probes.pop_front().unwrap_or(false)
        }

        fn recover(&mut self, budget: Duration) -> Result<(), RunError> {
            self.events.push("recover");
            assert!(!budget.is_zero());
            if self.recover_failures > 0 {
                self.recover_failures -= 1;
                return Err(RunError {
                    exit_code: 1,
                    message: "恢复请求未完成".into(),
                });
            }
            Ok(())
        }

        fn disarm(&mut self, lease: u64) -> Result<(), RunError> {
            self.events.push("disarm");
            assert_eq!(lease, 42);
            Ok(())
        }

        fn now(&self) -> Instant {
            self.clock
        }

        fn pause(&mut self, duration: Duration) {
            self.clock += duration;
        }
    }

    fn exercise(backend: &mut Stub) -> Result<RunOutcome, RunError> {
        let args = ["--", "/bin/false", "--child-option"].map(String::from);
        run(&RunOptions::parse(&args).unwrap(), backend)
    }

    #[test]
    fn success_and_child_failure_both_restore_before_releasing_the_lease() {
        for code in [0, 23] {
            let mut stub = Stub {
                child: Ok(code),
                ..Stub::default()
            };
            let outcome = exercise(&mut stub).unwrap();
            assert_eq!(outcome.exit_code, code);
            assert!(outcome.warnings.is_empty());
            assert_eq!(
                stub.events,
                ["export", "arm", "child", "import", "probe", "disarm"]
            );
            assert!(!stub.path.parent().unwrap().exists());
        }
    }

    #[test]
    fn app_missing_aborts_before_arming_or_running_a_test() {
        let mut stub = Stub {
            export_error: Some(RunError {
                exit_code: 3,
                message: "App 没在运行".into(),
            }),
            ..Stub::default()
        };
        assert_eq!(exercise(&mut stub).unwrap_err().exit_code, 3);
        assert_eq!(stub.events, ["export"]);
        assert!(!stub.path.parent().unwrap().exists());
    }

    #[test]
    fn old_background_service_aborts_before_starting_the_test() {
        let mut stub = Stub {
            arm_error: Some(RunError {
                exit_code: 1,
                message: "请先更新后台服务".into(),
            }),
            ..Stub::default()
        };
        assert_eq!(exercise(&mut stub).unwrap_err().message, "请先更新后台服务");
        assert_eq!(stub.events, ["export", "arm"]);
        assert!(!stub.path.parent().unwrap().exists());
    }

    #[test]
    fn offline_uses_the_apps_recover_action_and_requires_a_new_probe() {
        let mut stub = Stub {
            probes: VecDeque::from([false, false, true]),
            ..Stub::default()
        };
        let outcome = exercise(&mut stub).unwrap();
        assert!(outcome.warnings.is_empty());
        assert_eq!(
            stub.events,
            ["export", "arm", "child", "import", "probe", "recover", "probe", "probe", "disarm"]
        );
    }

    #[test]
    fn temporary_recover_failure_is_retried_if_still_offline() {
        let mut stub = Stub {
            probes: VecDeque::from([false, false, true]),
            recover_failures: 1,
            ..Stub::default()
        };
        assert!(exercise(&mut stub).unwrap().warnings.is_empty());
        assert_eq!(
            stub.events,
            [
                "export", "arm", "child", "import", "probe", "recover", "probe", "recover",
                "probe", "disarm"
            ]
        );
    }

    #[test]
    fn exhausted_recovery_leaves_the_system_fallback_armed() {
        let mut stub = Stub {
            probes: VecDeque::new(),
            ..Stub::default()
        };
        let start = stub.clock;
        let outcome = exercise(&mut stub).unwrap();
        assert_eq!(stub.clock - start, Duration::from_secs(150));
        assert!(outcome.warnings[0].contains("系统断网兜底"));
        assert!(stub.events.contains(&"recover"));
        assert!(!stub.events.contains(&"disarm"));
    }

    #[test]
    fn startup_error_still_rolls_back_and_failed_import_retains_the_private_snapshot() {
        let mut stub = Stub {
            child: Err(RunError {
                exit_code: 1,
                message: "测试命令无法启动".into(),
            }),
            import_error: Some(RunError {
                exit_code: 3,
                message: "App 没在运行".into(),
            }),
            ..Stub::default()
        };
        let outcome = exercise(&mut stub).unwrap();
        assert_eq!(outcome.exit_code, 1);
        assert_eq!(outcome.warnings.len(), 2);
        assert!(outcome.warnings[1].contains(&*stub.path.to_string_lossy()));
        assert_eq!(fs::metadata(&stub.path).unwrap().mode() & 0o777, 0o600);
        fs::remove_dir_all(stub.path.parent().unwrap()).unwrap();
        assert_eq!(
            stub.events,
            ["export", "arm", "child", "import", "probe", "disarm"]
        );
    }

    #[test]
    fn rejects_invalid_usage_and_passes_child_arguments_verbatim() {
        for argv in [
            vec!["--"],
            vec!["--max-offline", "0", "--", "true"],
            vec!["--timeout", "-1", "--", "true"],
            vec!["--probe", "http://example.com", "--", "true"],
            vec!["--probe", "https://user@example.com", "--", "true"],
            vec!["--timeout", "5", "--timeout", "5", "--", "true"],
            vec!["true"],
        ] {
            let args = argv.into_iter().map(String::from).collect::<Vec<_>>();
            assert_eq!(RunOptions::parse(&args).unwrap_err().exit_code, 2);
        }
        let args = ["--probe", "https://example.com/", "--", "true", "--", "a b"].map(String::from);
        let options = RunOptions::parse(&args).unwrap();
        assert_eq!(options.probe, "https://example.com/");
        assert_eq!(options.command, ["true", "--", "a b"]);
    }

    #[test]
    fn process_preserves_status_and_cancels_its_group_on_timeout() {
        let mut child = Command::new("/bin/sh");
        child.args(["-c", "exit 23"]);
        assert_eq!(
            run_command(&mut child, Instant::now() + Duration::from_secs(4), || None).unwrap(),
            ChildOutcome::Exited(23)
        );

        let (mut output, writer) = UnixStream::pair().unwrap();
        output
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let mut child = Command::new("/bin/sh");
        child.args(["-c", "/bin/sleep 5 & printf ready; wait"]);
        child.stdout(Stdio::from(OwnedFd::from(writer)));
        assert_eq!(
            run_command(
                &mut child,
                Instant::now() + Duration::from_millis(500),
                || None
            )
            .unwrap(),
            ChildOutcome::TimedOut
        );
        drop(child);
        let mut captured = Vec::new();
        output.read_to_end(&mut captured).unwrap();
        assert_eq!(captured, b"ready");
    }

    #[test]
    fn cli_interrupt_stops_the_child_without_killing_the_runner() {
        // Re-exec this one test so signal handlers in the shared test process
        // cannot be changed by this fixture.
        const FIXTURE: &str = "ALWAYSCONNECT_RUN_INTERRUPT_FIXTURE";
        if std::env::var_os(FIXTURE).is_none() {
            let status = Command::new(std::env::current_exe().unwrap())
                .args([
                    "cli_interrupt_stops_the_child_without_killing_the_runner",
                    "--quiet",
                ])
                .env(FIXTURE, "1")
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }
        let interrupts = Interrupts::install().unwrap();
        let mut child = Command::new("/bin/sleep");
        child.arg("5");
        let mut spawned = false;
        assert_eq!(
            run_command(&mut child, Instant::now() + Duration::from_secs(4), || {
                if spawned {
                    unsafe { libc::raise(libc::SIGINT) };
                }
                spawned = true;
                interrupts.pending()
            })
            .unwrap(),
            ChildOutcome::Interrupted(libc::SIGINT)
        );
    }
}
