use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Root-owned install path of the bundled official Hysteria2 client.
pub const BUNDLED_BIN: &str = "/Library/Application Support/AlwaysConnect-hysteria-client/bin/hysteria";
/// Root-owned (0711) parent directory for per-process `nobody`-owned config dirs.
pub const RUNTIME_DIR: &str = "/Library/Application Support/AlwaysConnect-hysteria";

pub(super) fn random_hex(bytes: usize) -> std::io::Result<String> {
    let mut f = std::fs::File::open("/dev/urandom")?;
    let mut buf = vec![0u8; bytes];
    f.read_exact(&mut buf)?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

pub(super) fn free_loopback_port() -> std::io::Result<u16> {
    let listener = crate::child_io::creation(|| TcpListener::bind(("127.0.0.1", 0)))?;
    Ok(listener.local_addr()?.port())
}

/// Checks the bundled client's code signature against this service's own
/// certificate (the platform shell does it: Security.framework).
pub type Verifier = extern "C" fn(*const std::os::raw::c_char) -> bool;

/// What a verified file looked like: a replaced or rewritten file is checked again.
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
    /// The file as it was when its signature last checked out.
    verified: Option<FileIdentity>,
    test_mode: bool,
}

static BINARY_CONFIG: OnceLock<Mutex<BinaryConfig>> = OnceLock::new();

fn binary_config() -> &'static Mutex<BinaryConfig> {
    BINARY_CONFIG.get_or_init(|| {
        Mutex::new(BinaryConfig { path: PathBuf::from(BUNDLED_BIN), verifier: None, verified: None, test_mode: false })
    })
}

/// Set by the service at start: where the client is and how to check its
/// signature. The check itself waits until a client is about to run, so a
/// service start without Hysteria2 proxies never reads the 20-odd MB file.
/// `test_mode` (non-root harnesses and examples): any existing file runs.
pub fn configure_binary(path: PathBuf, verifier: Option<Verifier>, test_mode: bool) {
    let mut cfg = binary_config().lock().unwrap();
    *cfg = BinaryConfig { path, verifier, verified: None, test_mode };
}

/// Every directory from `path`'s parent up to `/`: a real directory, owned
/// by root, writable by nobody else.
fn root_private_ancestors(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    path.ancestors().skip(1).filter(|p| !p.as_os_str().is_empty()).all(|dir| {
        std::fs::symlink_metadata(dir)
            .is_ok_and(|m| m.file_type().is_dir() && m.uid() == 0 && (m.mode() & 0o022) == 0)
    })
}

/// The client to run, as root only a root-private file whose signature
/// carries our certificate (checked once per file version, before its
/// first run; DESIGN §七十, AGENTS 提权与进程边界).
pub(super) fn resolve_verified_binary() -> Result<PathBuf, &'static str> {
    use std::os::unix::fs::MetadataExt;
    let mut cfg = binary_config().lock().unwrap();
    let is_root = unsafe { libc::geteuid() } == 0;
    if is_root && !cfg.test_mode {
        let meta = std::fs::symlink_metadata(&cfg.path)
            .map_err(|_| "未找到 Hysteria2 组件，请重新安装或更新后台服务")?;
        if !meta.file_type().is_file() || meta.uid() != 0 || (meta.mode() & 0o022) != 0 {
            return Err("Hysteria2 组件权限异常，已拒绝启动");
        }
        if !root_private_ancestors(&cfg.path) {
            return Err("Hysteria2 组件目录权限异常，已拒绝启动");
        }
        let identity = FileIdentity::of(&meta);
        if cfg.verified != Some(identity) {
            cfg.verified = None;
            let Some(verifier) = cfg.verifier else {
                return Err("未找到已验证签名的 Hysteria2 组件，请重新安装或更新后台服务");
            };
            let Ok(c_path) = std::ffi::CString::new(std::os::unix::ffi::OsStrExt::as_bytes(cfg.path.as_os_str())) else {
                return Err("Hysteria2 组件路径无效");
            };
            if !verifier(c_path.as_ptr()) {
                return Err("Hysteria2 组件签名不对，已拒绝启动，请重新安装或更新后台服务");
            }
            // Unchanged while it was being checked: this is the file that runs.
            let after = std::fs::symlink_metadata(&cfg.path).map(|m| FileIdentity::of(&m));
            if after.ok() != Some(identity) {
                return Err("Hysteria2 组件在检查时被改动，已拒绝启动");
            }
            cfg.verified = Some(identity);
        }
        return Ok(cfg.path.clone());
    }
    if cfg.path.is_file() {
        return Ok(cfg.path.clone());
    }
    if let Ok(env_path) = std::env::var("ALWAYSCONNECT_TEST_HYSTERIA") {
        let p = PathBuf::from(env_path);
        if p.is_file() {
            return Ok(p);
        }
    }
    Err("未找到 Hysteria2 组件")
}

pub(super) struct PrivateConfigDir {
    dir: PathBuf,
    pub(super) config_file: PathBuf,
}

impl PrivateConfigDir {
    /// Creates a private config directory with a 128-bit random name and writes
    /// `config.json`. When running as root, the parent dir is `0711 root:wheel`
    /// (unbrowseable by non-root), the child dir is `0700 nobody`, and the file
    /// is `0400 nobody`.
    pub(super) fn create(contents: &str, as_nobody: Option<(u32, u32)>) -> std::io::Result<Self> {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let parent = if as_nobody.is_some() {
            let p = PathBuf::from(RUNTIME_DIR);
            std::fs::create_dir_all(&p)?;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o711))?;
            p
        } else {
            let p = std::env::temp_dir().join(format!("ac-hysteria-{}", std::process::id()));
            std::fs::create_dir_all(&p)?;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700))?;
            p
        };
        let token = random_hex(16)?;
        let dir = parent.join(format!("run-{token}"));
        std::fs::create_dir(&dir)?;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
        let config_file = dir.join("config.json");
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o400)
            .open(&config_file)?;
        f.write_all(contents.as_bytes())?;
        drop(f);
        if let Some((uid, gid)) = as_nobody {
            chown_path(&dir, uid, gid)?;
            chown_path(&config_file, uid, gid)?;
        }
        Ok(PrivateConfigDir { dir, config_file })
    }

    pub(super) fn remove_file_only(&self) {
        let _ = std::fs::remove_file(&self.config_file);
    }
}

impl Drop for PrivateConfigDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.config_file);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn chown_path(path: &Path, uid: u32, gid: u32) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "bad path"))?;
    if unsafe { libc::chown(c.as_ptr(), uid, gid) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

pub(super) fn nobody_ids() -> Option<(u32, u32)> {
    if unsafe { libc::geteuid() } != 0 {
        return None;
    }
    let pw = unsafe { libc::getpwnam(c"nobody".as_ptr()) };
    if pw.is_null() {
        return None;
    }
    Some(unsafe { ((*pw).pw_uid, (*pw).pw_gid) })
}

/// Removes any leftover config directories from an earlier crashed Helper.
pub fn clean_runtime_dir() {
    let dir = Path::new(RUNTIME_DIR);
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if entry
                .file_name()
                .to_str()
                .is_some_and(|n| n.starts_with("run-"))
            {
                let _ = std::fs::remove_dir_all(path);
            }
        }
    }
}

pub(super) fn spawn_hysteria(bin: &Path, config_path: &Path, as_nobody: Option<(u32, u32)>) -> std::io::Result<Child> {
    use std::os::unix::process::CommandExt;
    let mut cmd = Command::new(bin);
    cmd.args(["client", "-c"])
        .arg(config_path)
        .args(["--log-format", "json", "--log-level", "info", "--disable-update-check"])
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    if let Some((uid, gid)) = as_nobody {
        cmd.uid(uid).gid(gid);
    }
    crate::reset_child_signals(&mut cmd);
    crate::child_io::spawn(&mut cmd)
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
