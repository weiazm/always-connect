//! Bounded test execution. The CLI supplies its existing control transport;
//! this module owns the order of operations and recovery deadlines.

use super::{input, Arg, PROTOCOL};
use serde_json::{json, Value};
use std::ffi::{c_char, c_void, CStr, CString, OsStr};
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub(crate) const USAGE: &str =
    "run [--max-offline 150] [--probe https://www.apple.com] [--timeout 300] [--require-host-network-restore] -- <命令…>";
pub(super) const CLI_ARGS: &[Arg] = &[
    Arg {
        flag: Some("--max-offline"),
        ..Arg::positional("max_offline", "int", false)
    },
    Arg {
        flag: Some("--probe"),
        ..Arg::positional("https_url", "string", false)
    },
    Arg {
        flag: Some("--timeout"),
        ..Arg::positional("timeout", "int", false)
    },
    Arg {
        name: "require_host_network_restore",
        kind: "bool",
        required: false,
        flag: Some("--require-host-network-restore"),
        values: &[],
    },
    Arg::positional("command", "string", true),
];
const DEFAULT_PROBE: &str = "https://www.apple.com";
const PROBE_TIMEOUT: Duration = Duration::from_secs(8);
/// Failed probes in a row before `recover`, which disconnects the VPN: one
/// slow answer is not an outage (DESIGN §89.7).
const OFFLINE_PROBES: u32 = 2;
const RETRY_INTERVAL: Duration = Duration::from_secs(3);
const CONFIRM_INTERVAL: Duration = Duration::from_secs(1);
const CONTROL_TIMEOUT: Duration = Duration::from_secs(4);
// Leave time for the App's 25 s XPC wait and control-channel delivery (§94.9).
const DISARM_TIMEOUT: Duration = Duration::from_secs(30);
const SNAPSHOT_TIMEOUT: Duration = Duration::from_secs(15);
// Recovery can include a system authorization prompt and privileged cleanup.
const RECOVER_TIMEOUT: Duration = Duration::from_secs(60);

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
    /// Fail unless the service proves it captured and then compared the
    /// host network (§94.9). An older CLI rejects the flag outright.
    require_host_network: bool,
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
        let mut require_host_network = false;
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
                let options = Self {
                    max_offline: max_offline.unwrap_or(Duration::from_secs(150)),
                    timeout: timeout.unwrap_or(Duration::from_secs(300)),
                    probe: probe.unwrap_or(DEFAULT_PROBE),
                    command,
                    require_host_network,
                };
                if (options.timeout + options.max_offline).as_secs()
                    >= crate::MAX_NETWORK_FALLBACK_LEASE_SECONDS as u64
                {
                    return Err(usage("测试时限加恢复时限须小于 24 小时。"));
                }
                return Ok(options);
            }
            if flag == "--require-host-network-restore" {
                if require_host_network {
                    return Err(usage("不支持或重复的 run 选项。"));
                }
                require_host_network = true;
                continue;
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
    /// The lease and, from a current service, its host network receipt.
    fn arm(&mut self, duration: Duration) -> Result<(Self::Lease, Option<crate::host_network::ArmReceipt>), RunError>;
    fn run_child(&mut self, command: &[String], deadline: Instant) -> Result<i32, RunError>;
    fn import_snapshot(&mut self, path: &Path, budget: Duration) -> Result<(), RunError>;
    fn probe(&mut self, url: &str, budget: Duration) -> bool;
    fn recover(&mut self, budget: Duration) -> Result<(), RunError>;
    /// Releases the lease, with the service's host network report (§94.9).
    fn disarm(&mut self, lease: Self::Lease) -> Result<Option<crate::host_network::Report>, RunError>;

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
    snapshot_root: &Path,
) -> Result<RunOutcome, RunError> {
    let mut snapshot = Snapshot::new(snapshot_root).map_err(|error| RunError {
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
    let (lease, armed) = backend.arm(lease_duration).map_err(|error| {
        if options.require_host_network {
            missing_host_receipt(&error.message)
        } else {
            error
        }
    })?;
    let mut warnings = Vec::new();
    if let Some(receipt) = &armed {
        warnings.push(format!("host-network: armed {}", serde_json::to_string(receipt).unwrap_or_default()));
    }
    let fingerprint = armed.as_ref().filter(|receipt| receipt.captured).and_then(|receipt| receipt.fingerprint.clone());
    if options.require_host_network && fingerprint.is_none() {
        // Nothing ran yet: release the lease and refuse (§94.9).
        let _ = backend.disarm(lease);
        let reason = armed.and_then(|receipt| receipt.error)
            .unwrap_or_else(|| "菜单栏 App 或后台服务版本过旧，没有给出回执".into());
        return Err(missing_host_receipt(&reason));
    }
    let child = backend.run_child(options.command, armed_at + options.timeout);
    let deadline = (backend.now() + options.max_offline).min(armed_at + lease_duration);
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
    let mut failed_probes = 0;
    let mut recovery_error = None;
    let mut host_residue = false;
    let mut host_verified = false;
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
            match backend.disarm(lease) {
                Err(error) => warnings.push(format!("无法撤销系统断网兜底：{}", error.message)),
                Ok(Some(report)) => {
                    warnings.push(format!("host-network: verified {}", serde_json::to_string(&report).unwrap_or_default()));
                    host_verified = report.verified && report.fingerprint.is_some() && report.fingerprint == fingerprint;
                    if let Some(error) = report.error.as_ref().filter(|_| !report.verified) {
                        warnings.push(format!("宿主机网络未能核对：{error}"));
                    }
                    if !report.restored.is_empty() {
                        warnings.push(format!("测试改动了宿主机网络，已还原：{}", report.restored.join("；")));
                    }
                    if !report.remaining.is_empty() {
                        warnings.push(format!("测试后宿主机网络仍有残留：{}", report.remaining.join("；")));
                        host_residue = true;
                    }
                }
                Ok(None) => {}
            }
            break;
        }
        failed_probes += 1;
        let remaining = deadline.saturating_duration_since(backend.now());
        if needs_recovery && failed_probes >= OFFLINE_PROBES && !remaining.is_zero() {
            recovery_error = backend.recover(remaining / 2).err();
            if recovery_error.is_none() {
                needs_recovery = false;
                continue;
            }
        }
        let remaining = deadline.saturating_duration_since(backend.now());
        // A first miss is confirmed soon, so even a short --max-offline
        // reaches recover; later retries keep the normal interval.
        let interval = if needs_recovery && failed_probes < OFFLINE_PROBES {
            CONFIRM_INTERVAL.min(remaining / 4)
        } else {
            RETRY_INTERVAL
        };
        backend.pause(remaining.min(interval));
    }
    // A residue the service could not restore fails an otherwise passing
    // test, so the next step never starts on a changed host (§94.9).
    let exit_code = if host_residue && exit_code == 0 { HOST_RESIDUE_EXIT } else { exit_code };
    let exit_code = if options.require_host_network && !host_verified && exit_code == 0 {
        warnings.push("没有取得与本次开始时一致的宿主机网络核对回执。".into());
        HOST_RECEIPT_EXIT
    } else { exit_code };
    Ok(RunOutcome {
        exit_code,
        warnings,
    })
}

/// Exit code of a passing test that left host network state behind.
pub(crate) const HOST_RESIDUE_EXIT: i32 = 6;
/// Exit code under `--require-host-network-restore` when the capture or the
/// final comparison was not confirmed by a matching receipt (§94.9).
pub(crate) const HOST_RECEIPT_EXIT: i32 = 7;

fn missing_host_receipt(reason: &str) -> RunError {
    RunError {
        exit_code: HOST_RECEIPT_EXIT,
        message: format!("没有取得宿主机网络指纹（{reason}），未运行测试命令。"),
    }
}

// The Swift client performs the same signed exchange as every other ctl
// action. A test command never gets a control descriptor or a privileged API.
type Exchange = extern "C" fn(*const c_void, *const c_char, u32) -> *mut c_char;

struct ControlBackend {
    exchange: Exchange,
    context: *const c_void,
    interrupts: Interrupts,
}

impl ControlBackend {
    fn request(&mut self, action: &str, args: Value, timeout: Duration) -> Result<Value, RunError> {
        if timeout.is_zero() {
            return Err(RunError {
                exit_code: 5,
                message: "已超过恢复时限".into(),
            });
        }
        let message = json!({"v": PROTOCOL, "action": action, "args": args});
        let message = CString::new(message.to_string()).expect("JSON escapes NUL bytes");
        let response = (self.exchange)(
            self.context,
            message.as_ptr(),
            timeout.as_millis().max(1) as u32,
        );
        let decoded = input(response).and_then(|text| serde_json::from_str::<Value>(text).ok());
        // The callback returns a C strdup allocation, including on error.
        unsafe { libc::free(response.cast()) };
        let Some(response) = decoded else {
            return Err(RunError {
                exit_code: 1,
                message: "无法读取 App 回复".into(),
            });
        };
        if response["ok"].as_bool() == Some(true) && response["result"].is_object() {
            return Ok(response["result"].clone());
        }
        let error = &response["error"];
        let exit_code = match error["code"].as_str() {
            Some("usage" | "unknown_action") => 2,
            Some("unavailable") => 3,
            Some("rejected") => 4,
            Some("timeout" | "needs_human") => 5,
            _ => 1,
        };
        Err(RunError {
            exit_code,
            message: error["message"].as_str().unwrap_or("动作失败").into(),
        })
    }

    fn snapshot(&mut self, action: &str, path: &Path, timeout: Duration) -> Result<(), RunError> {
        let path = path.to_str().ok_or_else(|| RunError {
            exit_code: 1,
            message: "配置快照路径须为 UTF-8".into(),
        })?;
        self.request(action, json!({"path":path,"snapshot":true}), timeout)?;
        Ok(())
    }
}

impl RunBackend for ControlBackend {
    type Lease = ();

    fn export_snapshot(&mut self, path: &Path) -> Result<(), RunError> {
        let actions = self.request("actions", json!({}), CONTROL_TIMEOUT)?;
        let supports = |id| {
            actions["actions"]
                .as_array()
                .is_some_and(|items| items.iter().any(|item| item["id"].as_str() == Some(id)))
        };
        if !(supports("config.import") && supports("recover") && supports("run")) {
            return Err(RunError {
                exit_code: 1,
                message: "请更新菜单栏 App，当前版本缺少测试回滚或恢复命令".into(),
            });
        }
        self.snapshot("config.export", path, SNAPSHOT_TIMEOUT)
    }

    fn arm(&mut self, duration: Duration) -> Result<((), Option<crate::host_network::ArmReceipt>), RunError> {
        let deadline = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| RunError {
                exit_code: 1,
                message: "系统时间无效，无法登记断网兜底".into(),
            })?
            + duration;
        let deadline = deadline.as_secs() + u64::from(deadline.subsec_nanos() > 0);
        let result = self.request(
            "run",
            json!({"operation":"arm","deadline":deadline}),
            CONTROL_TIMEOUT,
        )?;
        Ok(((), result["host_network"].as_str()
            .and_then(|text| serde_json::from_str::<crate::host_network::ArmReceipt>(text).ok())))
    }

    fn run_child(&mut self, command: &[String], deadline: Instant) -> Result<i32, RunError> {
        let mut child = Command::new(&command[0]);
        child.args(&command[1..]);
        // A separate process group cannot read a foreground terminal. Pipes
        // and redirected stdin are still passed through to the test command.
        if unsafe { libc::isatty(libc::STDIN_FILENO) } != 0 {
            child.stdin(Stdio::null());
        }
        match run_command(&mut child, deadline, || self.interrupts.pending()) {
            Ok(ChildOutcome::Exited(code)) => Ok(code),
            Ok(ChildOutcome::Interrupted(signal)) => Err(RunError {
                exit_code: 128 + signal,
                message: "测试已中断".into(),
            }),
            Ok(ChildOutcome::TimedOut) => Err(RunError {
                exit_code: 5,
                message: "测试命令超过运行时限".into(),
            }),
            Err(error) => Err(RunError {
                exit_code: 1,
                message: format!("无法运行测试命令：{error}"),
            }),
        }
    }

    fn import_snapshot(&mut self, path: &Path, budget: Duration) -> Result<(), RunError> {
        self.snapshot("config.import", path, budget.min(SNAPSHOT_TIMEOUT))
    }

    fn probe(&mut self, url: &str, budget: Duration) -> bool {
        probe_https(url, budget)
    }

    fn recover(&mut self, budget: Duration) -> Result<(), RunError> {
        let timeout = budget.min(RECOVER_TIMEOUT);
        let deadline = Instant::now() + timeout;
        match self.request("run", json!({"operation":"recover"}), timeout) {
            // Older App versions validate their action arguments before applying them.
            Err(error) if error.exit_code == 2 => self.request(
                "recover",
                json!({}),
                deadline.saturating_duration_since(Instant::now()),
            ).map(|_| ()),
            result => result.map(|_| ()),
        }
    }

    fn disarm(&mut self, (): ()) -> Result<Option<crate::host_network::Report>, RunError> {
        let result = self.request("run", json!({"operation":"disarm"}), DISARM_TIMEOUT)?;
        Ok(result["host_network"].as_str()
            .and_then(|text| serde_json::from_str::<crate::host_network::Report>(text).ok()))
    }
}

fn unavailable() -> RunError {
    RunError {
        exit_code: 3,
        message: "菜单栏 App 未运行，或控制通道不可用".into(),
    }
}

fn lock_run(dir: &Path) -> Result<fs::File, RunError> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(dir)
        .map_err(|_| unavailable())?;
    let owner = file.metadata().map_err(|_| unavailable())?;
    if owner.uid() != unsafe { libc::geteuid() } || owner.mode() & 0o077 != 0 {
        return Err(unavailable());
    }
    // The listener locks the directory itself. A separate file serializes
    // tests without blocking startup if the menu-bar App needs to restart.
    let fd = unsafe {
        libc::openat(
            file.as_raw_fd(),
            c"run.lock".as_ptr(),
            libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            0o600 as libc::c_int,
        )
    };
    if fd < 0 {
        return Err(unavailable());
    }
    let lock = unsafe { fs::File::from_raw_fd(fd) };
    let metadata = lock.metadata().map_err(|_| unavailable())?;
    if !metadata.is_file()
        || metadata.uid() != owner.uid()
        || metadata.nlink() != 1
        || metadata.mode() & 0o077 != 0
    {
        return Err(unavailable());
    }
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(RunError {
            exit_code: 1,
            message: "另一个命令行测试正在执行，或无法锁定测试入口".into(),
        });
    }
    Ok(lock)
}

#[no_mangle]
pub extern "C" fn ac_control_run(
    argv: *const c_char,
    socket: *const c_char,
    json_mode: u32,
    context: *const c_void,
    exchange: Exchange,
) -> i32 {
    let execute = || {
        let args = input(argv)
            .and_then(|text| serde_json::from_str::<Vec<String>>(text).ok())
            .ok_or_else(|| RunError {
                exit_code: 2,
                message: "无法读取测试命令参数".into(),
            })?;
        let options = RunOptions::parse(&args)?;
        if unsafe { libc::geteuid() } == 0 {
            return Err(RunError {
                exit_code: 4,
                message: "请用当前登录用户运行测试，无需 sudo。".into(),
            });
        }
        let socket = input(socket).ok_or_else(|| RunError {
            exit_code: 3,
            message: "无法读取控制通道路径".into(),
        })?;
        let control_directory = Path::new(socket).parent().ok_or_else(unavailable)?;
        let _lock = lock_run(control_directory)?;
        let interrupts = Interrupts::install().map_err(|error| RunError {
            exit_code: 1,
            message: format!("无法准备测试中断收尾：{error}"),
        })?;
        run(
            &options,
            &mut ControlBackend {
                exchange,
                context,
                interrupts,
            },
            control_directory,
        )
    };
    match execute() {
        Ok(outcome) => {
            for warning in outcome.warnings {
                eprintln!("{warning}");
            }
            outcome.exit_code
        }
        Err(error) => {
            if json_mode == 0 {
                eprintln!("{}", error.message);
            } else {
                let code = match error.exit_code {
                    2 => "usage",
                    3 => "unavailable",
                    4 => "rejected",
                    5 => "timeout",
                    _ => "failed",
                };
                println!(
                    "{}",
                    json!({"ok":false,"error":{"code":code,"message":error.message}})
                );
            }
            error.exit_code
        }
    }
}

struct Snapshot {
    directory: PathBuf,
    path: PathBuf,
    preserve: bool,
}

impl Snapshot {
    fn new(root: &Path) -> io::Result<Self> {
        let template = fs::canonicalize(root)?.join("alwaysconnect-run-XXXXXX");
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
pub(crate) struct Interrupts {
    handlers: Vec<(libc::c_int, libc::sigaction)>,
    previous_mask: Option<libc::sigset_t>,
}

impl Interrupts {
    pub(crate) fn install() -> io::Result<Self> {
        INTERRUPTED.store(0, Ordering::Relaxed);
        let mut installed = Self { handlers: Vec::new(), previous_mask: None };
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = record_interrupt as *const () as libc::sighandler_t;
        action.sa_flags = libc::SA_RESTART;
        unsafe { libc::sigemptyset(&mut action.sa_mask) };
        let mut interrupts: libc::sigset_t = unsafe { std::mem::zeroed() };
        unsafe { libc::sigemptyset(&mut interrupts) };
        for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            let mut previous = unsafe { std::mem::zeroed() };
            if unsafe { libc::sigaction(signal, &action, &mut previous) } != 0 {
                return Err(io::Error::last_os_error());
            }
            installed.handlers.push((signal, previous));
            unsafe { libc::sigaddset(&mut interrupts, signal) };
        }
        // A launcher can inherit blocked signals. The CLI needs to observe
        // interruptions while it waits for its child and rolls back settings.
        let mut previous_mask: libc::sigset_t = unsafe { std::mem::zeroed() };
        let code = unsafe { libc::pthread_sigmask(libc::SIG_UNBLOCK, &interrupts, &mut previous_mask) };
        if code != 0 {
            return Err(io::Error::from_raw_os_error(code));
        }
        installed.previous_mask = Some(previous_mask);
        Ok(installed)
    }

    pub(crate) fn pending(&self) -> Option<i32> {
        let signal = INTERRUPTED.load(Ordering::Relaxed);
        (signal != 0).then_some(signal)
    }
}

impl Drop for Interrupts {
    fn drop(&mut self) {
        if let Some(mask) = &self.previous_mask {
            unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, mask, std::ptr::null_mut()) };
        }
        for (signal, previous) in &self.handlers {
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

/// Reachable means a verified TLS connection to `url` that answered with a
/// status line, whatever the status. Only the headers are requested, so a
/// slow network is not mistaken for none (DESIGN §89.7).
pub(crate) fn probe_args(url: &str, budget: Duration) -> Vec<String> {
    let limit = format!("{:.3}", budget.as_secs_f64());
    ["-q", "--globoff", "--proto", "=https", "--noproxy", "*", "--silent", "--head",
     "--connect-timeout", &limit, "--max-time", &limit, "--", url]
        .into_iter().map(str::to_owned).collect()
}

pub(crate) fn probe_https(url: &str, budget: Duration) -> bool {
    let mut probe = Command::new("/usr/bin/curl");
    probe
        .args(probe_args(url, budget))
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
        host_report: Option<crate::host_network::Report>,
        arm_receipt: Option<crate::host_network::ArmReceipt>,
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
                host_report: None,
                arm_receipt: None,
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

        fn arm(&mut self, duration: Duration) -> Result<(u64, Option<crate::host_network::ArmReceipt>), RunError> {
            self.events.push("arm");
            assert_eq!(duration, Duration::from_secs(450));
            self.arm_error.take().map_or(Ok((42, self.arm_receipt.clone())), Err)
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

        fn disarm(&mut self, lease: u64) -> Result<Option<crate::host_network::Report>, RunError> {
            self.events.push("disarm");
            assert_eq!(lease, 42);
            Ok(self.host_report.clone())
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
        run(
            &RunOptions::parse(&args).unwrap(),
            backend,
            &std::env::temp_dir(),
        )
    }

    fn report(restored: &[&str], remaining: &[&str]) -> crate::host_network::Report {
        crate::host_network::Report {
            verified: true,
            fingerprint: Some("0123456789abcdef".into()),
            restored: restored.iter().map(|line| (*line).to_owned()).collect(),
            remaining: remaining.iter().map(|line| (*line).to_owned()).collect(),
            ..Default::default()
        }
    }

    fn captured() -> Option<crate::host_network::ArmReceipt> {
        Some(crate::host_network::ArmReceipt { captured: true, fingerprint: Some("0123456789abcdef".into()), error: None })
    }

    #[test]
    fn host_network_residue_is_reported_and_fails_a_passing_test() {
        let mut stub = Stub { arm_receipt: captured(), host_report: Some(report(&["防火墙跳过的接口（lo0）已恢复过滤"], &[])), ..Stub::default() };
        let outcome = exercise(&mut stub).unwrap();
        assert_eq!(outcome.exit_code, 0, "a restored residue does not fail the test");
        assert!(outcome.warnings[0].starts_with("host-network: armed {"));
        assert!(outcome.warnings[1].starts_with("host-network: verified {"));
        assert!(outcome.warnings[2].contains("已还原"));

        let remaining = report(&[], &["新增的防火墙锚点 com.apple.internet-sharing 仍在"]);
        let mut stub = Stub { arm_receipt: captured(), host_report: Some(remaining.clone()), ..Stub::default() };
        let outcome = exercise(&mut stub).unwrap();
        assert_eq!(outcome.exit_code, HOST_RESIDUE_EXIT);
        assert!(outcome.warnings.iter().any(|line| line.contains("仍有残留")));

        let mut stub = Stub { child: Ok(23), host_report: Some(remaining), ..Stub::default() };
        assert_eq!(exercise(&mut stub).unwrap().exit_code, 23, "a failing test keeps its own code");
    }

    fn exercise_required(stub: &mut Stub) -> Result<RunOutcome, RunError> {
        let args = ["--require-host-network-restore", "--", "/bin/false", "--child-option"].map(String::from);
        let options = RunOptions::parse(&args).unwrap();
        assert!(options.require_host_network);
        run(&options, stub, &std::env::temp_dir())
    }

    #[test]
    fn disarm_timeouts_allow_the_background_service_to_restore_and_report() {
        let service = include_str!("../network_fallback.rs").split_once("pub fn disarm_with_report(").unwrap().1;
        let budgets: Vec<u64> = service.split_once("Ok(report)").unwrap().0.split("Duration::from_secs(")
            .skip(1).map(|tail| tail.split_once(')').unwrap().0.parse().unwrap()).collect();
        assert_eq!(budgets.len(), 2, "restore/readback and reporting each have a budget");
        let app = include_str!("../../../Sources/App/HelperClient+ServiceAdmin.swift");
        let timeout: u64 = app.split_once("func disarmNetworkFallback(").unwrap().1
            .split_once("networkFallbackRPC(timeout: ").unwrap().1.split_once(',').unwrap().0.parse().unwrap();
        assert!(budgets.iter().sum::<u64>() < timeout && Duration::from_secs(timeout) < DISARM_TIMEOUT);
    }

    #[test]
    fn delayed_disarm_receipt_reaches_run() {
        extern "C" fn exchange(_: *const c_void, request: *const c_char, timeout_ms: u32) -> *mut c_char {
            let reply = if input(request).and_then(|text| serde_json::from_str::<Value>(text).ok())
                .is_some_and(|request| request["action"] == "run" && request["args"]["operation"] == "disarm")
                && timeout_ms >= 25_000
            {
                // Emulate the App replying after its former 3 s limit and
                // the former 4 s socket limit. No real timer is needed.
                json!({"ok":true,"result":{"host_network":serde_json::to_string(&report(&[], &[])).unwrap()}})
            } else {
                json!({"ok":false,"error":{"code":"timeout","message":"等候 App 回复超时"}})
            };
            unsafe { libc::strdup(CString::new(reply.to_string()).unwrap().as_ptr()) }
        }

        let mut control = ControlBackend {
            exchange,
            context: std::ptr::null(),
            interrupts: Interrupts { handlers: Vec::new(), previous_mask: None },
        };
        let mut stub = Stub { arm_receipt: captured(), host_report: control.disarm(()).unwrap(), ..Stub::default() };
        let outcome = exercise_required(&mut stub).unwrap();
        assert_eq!(outcome.exit_code, 0);
        assert!(outcome.warnings[1].starts_with("host-network: verified "));
    }

    #[test]
    fn required_restore_refuses_to_start_without_a_capture_receipt() {
        // An older App or service gives no receipt; a current one may fail to read.
        for receipt in [None, Some(crate::host_network::ArmReceipt { error: Some("读不到防火墙锚点".into()), ..Default::default() })] {
            let mut stub = Stub { arm_receipt: receipt, ..Stub::default() };
            let error = exercise_required(&mut stub).unwrap_err();
            assert_eq!(error.exit_code, HOST_RECEIPT_EXIT);
            assert!(error.message.contains("未运行测试命令"));
            assert_eq!(stub.events, ["export", "arm", "disarm"], "the lease is released and nothing runs");
        }
    }

    #[test]
    fn required_restore_needs_a_matching_verified_report() {
        let mut stub = Stub { arm_receipt: captured(), host_report: Some(report(&[], &[])), ..Stub::default() };
        assert_eq!(exercise_required(&mut stub).unwrap().exit_code, 0);

        let unverified = crate::host_network::Report::unverified("没有本次测试开始时的宿主机网络指纹");
        let other = crate::host_network::Report { fingerprint: Some("ffffffffffffffff".into()), ..report(&[], &[]) };
        for host_report in [None, Some(unverified), Some(other)] {
            let mut stub = Stub { arm_receipt: captured(), host_report, ..Stub::default() };
            assert_eq!(exercise_required(&mut stub).unwrap().exit_code, HOST_RECEIPT_EXIT);
        }
        // Without the flag a missing report is only a warning.
        let mut stub = Stub { arm_receipt: captured(), ..Stub::default() };
        assert_eq!(exercise(&mut stub).unwrap().exit_code, 0);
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

        stub.events.clear();
        stub.arm_error = Some(RunError { exit_code: 1, message: "请先更新后台服务".into() });
        let error = exercise_required(&mut stub).unwrap_err();
        assert_eq!(error.exit_code, HOST_RECEIPT_EXIT);
        assert!(error.message.contains("请先更新后台服务"));
        assert_eq!(stub.events, ["export", "arm"], "a rejected arm owns no lease to disarm");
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
            ["export", "arm", "child", "import", "probe", "probe", "recover", "probe", "disarm"]
        );
    }

    #[test]
    fn approved_cleanup_can_finish_before_https_returns() {
        let mut stub = Stub {
            child: Ok(23),
            probes: VecDeque::from([false, false, false, false, false, true]),
            ..Stub::default()
        };
        let started = stub.clock;
        let outcome = exercise(&mut stub).unwrap();
        assert_eq!(outcome.exit_code, 23);
        assert!(outcome.warnings.is_empty());
        assert!(stub.clock - started >= Duration::from_secs(40));
        assert_eq!(stub.events,
            ["export", "arm", "child", "import", "probe", "probe", "recover",
             "probe", "probe", "probe", "probe", "disarm"]);
    }

    #[test]
    fn recovery_wire_falls_back_only_when_the_older_app_rejects_the_operation() {
        struct Fixture {
            mode: &'static str,
            calls: Vec<(Value, u32)>,
        }
        extern "C" fn exchange(ctx: *const c_void, request: *const c_char, timeout: u32) -> *mut c_char {
            let fixture = unsafe { &mut *ctx.cast_mut().cast::<Fixture>() };
            let request: Value = serde_json::from_str(&input(request).unwrap()).unwrap();
            let reply = if request["action"] == "run" && fixture.mode == "old" {
                json!({"ok":false,"error":{"code":"usage"}})
            } else if fixture.mode == "cancelled" {
                json!({"ok":false,"error":{"code":"needs_human"}})
            } else {
                json!({"ok":true,"result":{}})
            };
            fixture.calls.push((request, timeout));
            unsafe { libc::strdup(CString::new(reply.to_string()).unwrap().as_ptr()) }
        }
        for mode in ["current", "old", "cancelled"] {
            let mut fixture = Fixture { mode, calls: Vec::new() };
            let mut control = ControlBackend {
                exchange,
                context: (&mut fixture as *mut Fixture).cast(),
                interrupts: Interrupts { handlers: Vec::new(), previous_mask: None },
            };
            let result = control.recover(Duration::from_secs(40));
            assert_eq!(result.is_ok(), mode != "cancelled");
            assert_eq!(fixture.calls[0].0["args"]["operation"], "recover");
            assert_eq!(fixture.calls[0].1, 40_000);
            if mode == "old" {
                assert_eq!(fixture.calls.len(), 2);
                assert_eq!(fixture.calls[1].0["action"], "recover");
                assert!(fixture.calls[1].1 <= 40_000);
            } else {
                assert_eq!(fixture.calls.len(), 1);
            }
        }
    }

    #[test]
    fn one_slow_probe_never_disconnects_the_user() {
        let mut stub = Stub {
            probes: VecDeque::from([false, true]),
            ..Stub::default()
        };
        assert!(exercise(&mut stub).unwrap().warnings.is_empty());
        assert_eq!(stub.events, ["export", "arm", "child", "import", "probe", "probe", "disarm"]);
    }

    #[test]
    fn the_probe_asks_only_for_headers_and_accepts_any_status() {
        let args = probe_args("https://example.org", Duration::from_secs(8));
        assert!(args.iter().any(|arg| arg == "--head"));
        assert!(!args.iter().any(|arg| arg == "--fail" || arg == "-f"));
        assert_eq!(args.last().map(String::as_str), Some("https://example.org"));
    }

    #[test]
    fn temporary_recover_failure_is_retried_if_still_offline() {
        let mut stub = Stub {
            probes: VecDeque::from([false, false, false, true]),
            recover_failures: 1,
            ..Stub::default()
        };
        assert!(exercise(&mut stub).unwrap().warnings.is_empty());
        assert_eq!(
            stub.events,
            [
                "export", "arm", "child", "import", "probe", "probe", "recover", "probe", "recover",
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
            let status = crate::child_io::status(
                Command::new(std::env::current_exe().unwrap())
                    .args([
                        "cli_interrupt_stops_the_child_without_killing_the_runner",
                        "--quiet",
                    ])
                    .env(FIXTURE, "1"),
            )
            .unwrap();
            assert!(status.success());
            return;
        }
        // Model a launcher that preserves a blocked SIGINT across exec.
        let mut blocked: libc::sigset_t = unsafe { std::mem::zeroed() };
        unsafe {
            libc::sigemptyset(&mut blocked);
            libc::sigaddset(&mut blocked, libc::SIGINT);
            assert_eq!(libc::pthread_sigmask(libc::SIG_BLOCK, &blocked, std::ptr::null_mut()), 0);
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
        drop(interrupts);
        let mut current: libc::sigset_t = unsafe { std::mem::zeroed() };
        unsafe {
            assert_eq!(libc::pthread_sigmask(libc::SIG_SETMASK, std::ptr::null(), &mut current), 0);
            assert_eq!(libc::sigismember(&current, libc::SIGINT), 1);
        }
    }
}
