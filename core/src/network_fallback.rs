//! A one-shot recovery lease held by an independent launchd job (§89.2).
//! Only the signed App can request a lease through the privileged service.

use crate::{host_network, MAX_NETWORK_FALLBACK_LEASE_SECONDS};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

const MAX_RECORD_BYTES: u64 = 512;

#[derive(Deserialize, Serialize)]
struct Lease {
    boot: String,
    uid: u32,
    deadline: i64,
}

struct Store<'a> {
    directory: &'a Path,
    boot: &'a str,
}

struct LockedDirectory(File);

impl Drop for LockedDirectory {
    fn drop(&mut self) {
        // A concurrent child can hold a copy until exec. Release the lock
        // when this operation ends, even while that copy is still open.
        unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
    }
}

fn private_directory(path: &Path) -> io::Result<File> {
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(path)?;
    let metadata = dir.metadata()?;
    if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o077 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(dir)
}

impl Store<'_> {
    fn pending(&self) -> PathBuf {
        self.directory.join("pending")
    }

    fn path(&self) -> PathBuf {
        self.pending().join("deadline.json")
    }

    fn fingerprint_path(&self) -> PathBuf {
        // Outside the watched queue, so it never starts the recovery job.
        self.directory.join("host-network.json")
    }

    // Serialize changes across the worker and all Helper lifetimes. XPC never
    // waits for the reset script, which can itself stop the Helper.
    fn lock(&self, nonblocking: bool) -> io::Result<LockedDirectory> {
        let dir = private_directory(self.directory)?;
        private_directory(&self.pending())?;
        let flags = libc::LOCK_EX | if nonblocking { libc::LOCK_NB } else { 0 };
        loop {
            if unsafe { libc::flock(dir.as_raw_fd(), flags) } == 0 {
                return Ok(LockedDirectory(dir));
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }

    // Call with the lock held. An invalid record or a record from another
    // boot cannot authorize a reset.
    fn current(&self) -> io::Result<Option<(Lease, File)>> {
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(self.path())
        {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let metadata = file.metadata()?;
        if !metadata.is_file()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o077 != 0
            || metadata.nlink() != 1
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let mut bytes = Vec::new();
        (&file).take(MAX_RECORD_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 <= MAX_RECORD_BYTES {
            if let Ok(lease) = serde_json::from_slice::<Lease>(&bytes) {
                if lease.boot == self.boot && lease.deadline > 0 {
                    return Ok(Some((lease, file)));
                }
            }
        }
        fs::remove_file(self.path())?;
        Ok(None)
    }

    fn arm<T>(&self, uid: u32, deadline: i64, now: i64, capture: impl FnOnce() -> T) -> io::Result<T> {
        if self.boot.is_empty()
            || deadline <= now
            || deadline > now.saturating_add(MAX_NETWORK_FALLBACK_LEASE_SECONDS)
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let _lock = self.lock(true)?;
        if self.current()?.is_some() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        match fs::remove_file(self.fingerprint_path()) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let lease = Lease {
            boot: self.boot.into(),
            uid,
            deadline,
        };
        let bytes = serde_json::to_vec(&lease)?;
        let mut random = [0u8; 8];
        File::open("/dev/urandom")?.read_exact(&mut random)?;
        let temporary = self
            .directory
            .join(format!(".deadline.{:016x}", u64::from_ne_bytes(random)));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        // Publish into the watched queue only after the complete record is durable.
        let result = file
            .write_all(&bytes)
            .and_then(|()| file.sync_all())
            .and_then(|()| fs::rename(&temporary, self.path()));
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result?;
        Ok(capture())
    }

    fn disarm<T>(&self, uid: u32, verify: impl FnOnce() -> T) -> io::Result<Option<T>> {
        let _lock = self.lock(true)?;
        let Some((lease, _)) = self.current()? else {
            return Ok(None);
        };
        if lease.uid != uid {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        // Keep the fallback armed until the report is ready. If the service
        // stops during verification, the independent worker can still run.
        let report = verify();
        fs::remove_file(self.path())?;
        let _ = fs::remove_file(self.fingerprint_path());
        Ok(Some(report))
    }

    fn capture_host_network(&self, host: &mut impl host_network::HostNetwork) -> host_network::ArmReceipt {
        let fingerprint = match host_network::capture(host) {
            Ok(fingerprint) => fingerprint,
            Err(error) => return host_network::ArmReceipt { error: Some(error), ..Default::default() },
        };
        let written = (|| -> io::Result<()> {
            let bytes = serde_json::to_vec(&fingerprint)?;
            let mut random = [0u8; 8];
            File::open("/dev/urandom")?.read_exact(&mut random)?;
            let temporary = self.directory.join(format!(
                ".host-network.{:016x}", u64::from_ne_bytes(random)
            ));
            let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600)
                .open(&temporary)?;
            let result = file.write_all(&bytes)
                .and_then(|()| file.sync_all())
                .and_then(|()| fs::rename(&temporary, self.fingerprint_path()));
            if result.is_err() {
                let _ = fs::remove_file(&temporary);
            }
            result
        })();
        match written {
            Ok(()) => host_network::ArmReceipt {
                captured: true, fingerprint: Some(fingerprint.digest()), error: None,
            },
            Err(_) => host_network::ArmReceipt { error: Some("宿主机网络指纹未能保存".into()), ..Default::default() },
        }
    }

    fn verify_host_network(&self, host: &mut impl host_network::HostNetwork) -> host_network::Report {
        let Ok(bytes) = fs::read(self.fingerprint_path()) else {
            return host_network::Report::unverified("没有本次测试开始时的宿主机网络指纹");
        };
        let Ok(before) = serde_json::from_slice::<host_network::Fingerprint>(&bytes) else {
            return host_network::Report::unverified("宿主机网络指纹无法解析");
        };
        host_network::restore(&before, host)
    }

    fn run(
        &self,
        now: impl Fn() -> i64,
        mut wait_until: impl FnMut(i64) -> io::Result<()>,
        mut probe: impl FnMut() -> io::Result<bool>,
        mut reset: impl FnMut() -> bool,
        log: impl Fn(&str),
    ) -> io::Result<()> {
        loop {
            let (lease, observed) = {
                let _lock = self.lock(false)?;
                let Some(current) = self.current()? else {
                    return Ok(());
                };
                current
            };
            if now() < lease.deadline {
                wait_until(lease.deadline)?;
                continue;
            }

            let online = probe();
            let _lock = self.lock(false)?;
            let Some((current, file)) = self.current()? else {
                return Ok(());
            };
            // Keep the original fd open so its inode cannot be reused during
            // the probe. A cancel and a rearm with the same deadline is new.
            if file.metadata()?.ino() != observed.metadata()?.ino() || now() < current.deadline {
                continue;
            }
            match online {
                Ok(true) => log("deadline reached, HTTPS reachable"),
                Ok(false) => {
                    log("deadline reached, HTTPS unavailable; restoring network");
                    if reset() {
                        log("network reset verified");
                    } else {
                        log("network reset did not verify connectivity");
                    }
                }
                Err(_) => log("HTTPS probe could not run; recovery skipped"),
            }
            fs::remove_file(self.path())?;
            return Ok(());
        }
    }
}

#[cfg(target_os = "macos")]
pub(crate) mod macos {
    use super::*;
    use std::os::fd::{FromRawFd, OwnedFd};
    use std::process::{Command, Stdio};
    use std::time::Duration;

    const DIRECTORY: &str = "/Library/Application Support/AlwaysConnect/network-fallback";
    const JOB: &str = "system/com.alwaysconnect.app.network-fallback";

    pub fn now() -> i64 {
        unsafe { libc::time(std::ptr::null_mut()) }
    }

    fn store(boot: &str) -> io::Result<Store<'_>> {
        if unsafe { libc::geteuid() } != 0 || boot.is_empty() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let directory = Path::new(DIRECTORY);
        private_directory(directory.parent().unwrap())?;
        Ok(Store { directory, boot })
    }

    fn system_command(program: &str) -> Command {
        let mut command = Command::new(program);
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        command
    }

    pub fn arm(boot: &str, uid: u32, deadline: i64) -> io::Result<()> {
        arm_with_receipt(boot, uid, deadline).map(|_| ())
    }

    /// Arm, then take the host network fingerprint (§94.9). Only a lease
    /// that was really granted gets a fingerprint: a refused second arm
    /// never replaces the first run's.
    pub fn arm_with_receipt(boot: &str, uid: u32, deadline: i64) -> io::Result<host_network::ArmReceipt> {
        let store = store(boot)?;
        let reset = fs::symlink_metadata(store.directory.join("reset-network.sh"))?;
        if !reset.is_file() || reset.uid() != 0 || reset.mode() & 0o077 != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if !crate::child_io::status(system_command("/bin/launchctl").args(["print", JOB]))?
            .success()
        {
            return Err(io::ErrorKind::NotFound.into());
        }
        store.arm(uid, deadline, now(), || {
            store.capture_host_network(&mut host_network::system::System::new(Duration::from_secs(2)))
        })
    }

    pub fn disarm(boot: &str, uid: u32) -> io::Result<()> {
        store(boot)?.disarm(uid, || ()).map(|_| ())
    }

    /// Restore and read back the host network before removing the lease (§94.9).
    pub fn disarm_with_report(boot: &str, uid: u32) -> io::Result<host_network::Report> {
        let store = store(boot)?;
        let report = store.disarm(uid, || {
            store.verify_host_network(&mut host_network::system::System::new(Duration::from_secs(20)))
        })?.unwrap_or_else(|| host_network::Report::unverified("没有本次测试的断网兜底登记"));
        if !report.is_clean() || report.error.is_some() {
            let message = report.restored.iter().chain(&report.remaining).chain(&report.error)
                .map(String::as_str).collect::<Vec<_>>().join("；");
            let _ = crate::network_check::read_bounded_command(
                system_command("/usr/bin/logger").args(["-t", "AlwaysConnect-network-fallback", &message]),
                Duration::from_secs(1),
                1024,
            );
        }
        Ok(report)
    }

    fn log(message: &str) {
        let _ = crate::child_io::status(system_command("/usr/bin/logger")
            .args(["-t", "AlwaysConnect-network-fallback", message]));
    }

    /// Online means a verified TLS connection that answered with a status
    /// line. Only the headers are asked for: a slow network must not count as
    /// offline because a whole page took too long (DESIGN §89.7). Two tries a
    /// few seconds apart, so one slow answer never resets the network.
    fn probe() -> io::Result<bool> {
        for attempt in 0..2 {
            if attempt > 0 {
                std::thread::sleep(std::time::Duration::from_secs(3));
            }
            if probe_once()? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn probe_once() -> io::Result<bool> {
        let status = crate::child_io::status(system_command("/usr/bin/curl")
            .args([
                "--disable",
                "--silent",
                "--head",
                "--noproxy",
                "*",
                "--proto",
                "=https",
                "--max-time",
                "6",
                "--output",
                "/dev/null",
                "https://www.apple.com/",
            ]))?;
        status
            .code()
            .map(|code| code == 0)
            .ok_or(io::ErrorKind::Interrupted.into())
    }

    fn reset(store: &Store<'_>) -> bool {
        crate::child_io::status(system_command("/bin/bash").arg(store.directory.join("reset-network.sh")))
            .is_ok_and(|status| status.success())
    }

    pub fn run(boot: &str) -> i32 {
        let result = (|| {
            let store = store(boot)?;
            let watch = Watch::new(&store.pending())?;
            store.run(
                now,
                |deadline| watch.wait_until(deadline),
                probe,
                || reset(&store),
                log,
            )
        })();
        if result.is_ok() {
            0
        } else {
            log("could not read or wait for the recovery deadline");
            1
        }
    }

    // Register before reading the first record. Changes during the read or
    // before entering kevent remain queued. A disarm wakes the worker without
    // polling, and the absolute timer uses the deadline's wall clock.
    struct Watch {
        queue: OwnedFd,
        _directory: File,
    }

    impl Watch {
        fn new(path: &Path) -> io::Result<Self> {
            let directory = private_directory(path)?;
            let fd = unsafe { libc::kqueue() };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let queue = unsafe { OwnedFd::from_raw_fd(fd) };
            if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
                return Err(io::Error::last_os_error());
            }
            let change = libc::kevent {
                ident: directory.as_raw_fd() as usize,
                filter: libc::EVFILT_VNODE,
                flags: libc::EV_ADD | libc::EV_CLEAR,
                fflags: libc::NOTE_WRITE,
                data: 0,
                udata: std::ptr::null_mut(),
            };
            if unsafe { libc::kevent(fd, &change, 1, std::ptr::null_mut(), 0, std::ptr::null()) }
                < 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(Self {
                queue,
                _directory: directory,
            })
        }

        fn wait_until(&self, deadline: i64) -> io::Result<()> {
            let timer = libc::kevent {
                ident: 1,
                filter: libc::EVFILT_TIMER,
                flags: libc::EV_ADD | libc::EV_ONESHOT,
                fflags: libc::NOTE_ABSOLUTE | libc::NOTE_SECONDS,
                data: deadline as isize,
                udata: std::ptr::null_mut(),
            };
            let mut event = std::mem::MaybeUninit::<libc::kevent>::uninit();
            let count = unsafe {
                libc::kevent(
                    self.queue.as_raw_fd(),
                    &timer,
                    1,
                    event.as_mut_ptr(),
                    1,
                    std::ptr::null(),
                )
            };
            if count < 0 {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(error);
                }
            } else if count == 1 {
                let event = unsafe { event.assume_init() };
                if event.flags & libc::EV_ERROR != 0 {
                    return Err(io::Error::from_raw_os_error(event.data as i32));
                }
            }
            Ok(())
        }
    }

    #[cfg(test)]
    #[test]
    fn macos_watch_can_wake_for_removal_and_for_the_absolute_deadline() {
        use std::os::unix::fs::PermissionsExt;
        use std::time::Duration;

        let directory = tempfile::tempdir().unwrap();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let record = directory.path().join("deadline.json");
        File::create(&record).unwrap();
        let watch = Watch::new(directory.path()).unwrap();
        fs::remove_file(&record).unwrap();
        let later = now() + 4;
        watch.wait_until(later).unwrap();
        assert!(now() < later, "record removal did not wake the worker");

        // Bound the test even if the kernel timer registration regresses.
        let (done, cancelled) = std::sync::mpsc::channel();
        let wake_file = record.clone();
        let watchdog = std::thread::spawn(move || {
            if cancelled.recv_timeout(Duration::from_secs(4)).is_err() {
                File::create(wake_file).unwrap();
                return false;
            }
            true
        });
        let deadline = now() + 1;
        watch.wait_until(deadline).unwrap();
        let _ = done.send(());
        assert!(
            watchdog.join().unwrap(),
            "absolute timer did not wake the worker"
        );
        assert!(now() >= deadline, "absolute timer woke before the deadline");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    const UID: u32 = 501;

    fn fixture() -> tempfile::TempDir {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        fs::DirBuilder::new()
            .mode(0o700)
            .create(temp.path().join("pending"))
            .unwrap();
        temp
    }

    use std::os::unix::fs::DirBuilderExt;

    #[test]
    fn lock_is_released_even_while_a_child_still_has_a_copy() {
        let temp = fixture();
        let store = Store {
            directory: temp.path(),
            boot: "test-boot",
        };
        let locked = store.lock(true).unwrap();
        let child_copy = locked.0.try_clone().unwrap();
        assert!(store.lock(true).is_err());
        drop(locked);
        assert!(store.lock(true).is_ok());
        drop(child_copy);
    }

    #[test]
    fn rejects_invalid_deadlines_and_a_second_owner() {
        let temp = fixture();
        let store = Store {
            directory: temp.path(),
            boot: "test-boot",
        };
        assert_eq!(
            store.arm(UID, 10, 10, || ()).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            store
                .arm(UID, 11 + MAX_NETWORK_FALLBACK_LEASE_SECONDS, 10, || ())
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        store
            .arm(UID, 10 + MAX_NETWORK_FALLBACK_LEASE_SECONDS, 10, || ())
            .unwrap();
        assert_eq!(
            store.arm(UID, 15, 10, || ()).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(
            store.disarm(UID + 1, || ()).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert!(store.path().exists());
        store.disarm(UID, || ()).unwrap();
        store.disarm(UID, || ()).unwrap();
        assert!(!store.path().exists());
    }

    #[test]
    fn keeps_the_lease_and_fingerprint_until_the_host_report_is_ready() {
        struct Host<'a> {
            forwarding: u32,
            check_lease: &'a dyn Fn(),
        }
        impl host_network::HostNetwork for Host<'_> {
            fn pfctl(&mut self, _: &[&str]) -> Option<String> { Some(String::new()) }
            fn sysctl(&mut self, name: &str) -> Option<u32> {
                (self.check_lease)();
                Some(if name.ends_with("forwarding") { self.forwarding } else { 1 })
            }
            fn set_sysctl(&mut self, _: &str, value: u32) -> bool {
                (self.check_lease)();
                self.forwarding = value;
                true
            }
            fn interfaces(&mut self) -> Option<Vec<String>> { Some(vec!["lo0".into()]) }
        }

        let temp = fixture();
        let store = Store { directory: temp.path(), boot: "test-boot" };
        let mut host = Host { forwarding: 0, check_lease: &|| assert!(store.path().exists()) };
        let receipt = store.arm(UID, 20, 10, || store.capture_host_network(&mut host)).unwrap();
        assert!(receipt.captured);
        let original = fs::read(store.fingerprint_path()).unwrap();
        assert_eq!(store.disarm(UID + 1, || unreachable!()).unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(fs::read(store.fingerprint_path()).unwrap(), original);
        assert!(store.path().exists());
        let blocked = || {
            assert!(store.path().exists());
            assert_eq!(fs::read(store.fingerprint_path()).unwrap(), original);
            assert_eq!(store.arm(UID, 30, 20, || ()).unwrap_err().kind(), io::ErrorKind::WouldBlock);
            assert_eq!(store.disarm(UID, || ()).unwrap_err().kind(), io::ErrorKind::WouldBlock);
        };
        let mut host = Host { forwarding: 1, check_lease: &blocked };
        let report = store.disarm(UID, || store.verify_host_network(&mut host)).unwrap().unwrap();
        assert!(report.verified);
        assert_eq!(report.fingerprint, receipt.fingerprint);
        assert_eq!(report.restored.len(), 1);
        assert!(report.remaining.is_empty());
        assert_eq!(host.forwarding, 0);
        assert!(!store.path().exists());
        assert!(!store.fingerprint_path().exists());
    }

    #[test]
    fn expires_after_wait_and_only_resets_when_https_fails() {
        for online in [true, false] {
            let temp = fixture();
            let store = Store {
                directory: temp.path(),
                boot: "test-boot",
            };
            store.arm(UID, 20, 10, || ()).unwrap();
            let time = Cell::new(10);
            let resets = Cell::new(0);
            store
                .run(
                    || time.get(),
                    |deadline| {
                        assert_eq!(deadline, 20);
                        assert_eq!(resets.get(), 0);
                        time.set(deadline);
                        Ok(())
                    },
                    || {
                        assert_eq!(time.get(), 20);
                        Ok(online)
                    },
                    || {
                        resets.set(resets.get() + 1);
                        assert_eq!(
                            store.disarm(UID, || ()).unwrap_err().kind(),
                            io::ErrorKind::WouldBlock
                        );
                        false
                    },
                    |_| {},
                )
                .unwrap();
            assert_eq!(resets.get(), u32::from(!online));
            assert!(!store.path().exists());
        }
    }

    #[test]
    fn cancellation_while_waiting_skips_the_probe() {
        let temp = fixture();
        let store = Store {
            directory: temp.path(),
            boot: "test-boot",
        };
        store.arm(UID, 20, 10, || ()).unwrap();
        store
            .run(
                || 10,
                |_| store.disarm(UID, || ()).map(|_| ()),
                || panic!("cancelled lease probed"),
                || panic!("cancelled lease reset the network"),
                |_| {},
            )
            .unwrap();
        assert!(!store.path().exists());
    }

    #[test]
    fn cancel_and_rearm_during_probe_discards_the_old_probe() {
        let temp = fixture();
        let store = Store {
            directory: temp.path(),
            boot: "test-boot",
        };
        store.arm(UID, 20, 10, || ()).unwrap();
        let probes = Cell::new(0);
        store
            .run(
                || 20,
                |_| panic!("deadline is due"),
                || {
                    probes.set(probes.get() + 1);
                    if probes.get() == 1 {
                        store.disarm(UID, || ()).unwrap();
                        store.arm(UID, 20, 19, || ()).unwrap();
                        Ok(false)
                    } else {
                        Ok(true)
                    }
                },
                || panic!("the superseded probe must not reset the network"),
                |_| {},
            )
            .unwrap();
        assert_eq!(probes.get(), 2);
        assert!(!store.path().exists());
    }

    #[test]
    fn old_boot_is_discarded_without_a_probe() {
        let temp = fixture();
        let store = Store {
            directory: temp.path(),
            boot: "old-boot",
        };
        store.arm(UID, 15, 10, || ()).unwrap();
        fs::write(store.fingerprint_path(), b"old fingerprint").unwrap();
        let store = Store {
            boot: "new-boot",
            ..store
        };
        store
            .run(
                || 20,
                |_| panic!("old lease waited"),
                || panic!("old lease probed"),
                || panic!("old lease reset the network"),
                |_| {},
            )
            .unwrap();
        assert!(!store.path().exists());
        assert_eq!(store.disarm(UID, || panic!("must not use a stale fingerprint")).unwrap(), None::<()>);
        store.arm(UID, 30, 20, || assert!(!store.fingerprint_path().exists())).unwrap();
    }
}
