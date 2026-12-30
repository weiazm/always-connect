//! A one-shot recovery lease held by an independent launchd job (§89.2).
//! Only the signed App can request a lease through the privileged service.

use crate::MAX_NETWORK_FALLBACK_LEASE_SECONDS;
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

const MAX_RECORD_BYTES: u64 = 512;
/// Sleep gap (continuous - uptime) large enough to mean the Mac slept (DESIGN §140.2).
const WAKE_SLEEP_THRESHOLD: i64 = 5;
/// After wake, require this many awake seconds with a physical network before
/// judging an expired lease offline and resetting.
const WAKE_PHYSICAL_SETTLE_SECONDS: i64 = 15;
/// Upper bound on waiting for a physical network after wake so an unplugged
/// Mac still recovers.
const WAKE_MAX_WAIT_SECONDS: i64 = 45;
const WAKE_POLL_SECONDS: i64 = 2;

#[derive(Clone, Copy, Debug)]
struct Clock {
    wall: i64,
    continuous: i64,
    uptime: i64,
}

impl Clock {
    #[cfg(test)]
    fn wall_only(now: i64) -> Self {
        Self { wall: now, continuous: now, uptime: now }
    }

    fn sleep_offset(self) -> i64 {
        self.continuous.saturating_sub(self.uptime)
    }
}

#[derive(Deserialize, Serialize)]
struct Lease {
    boot: String,
    uid: u32,
    deadline: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    uptime_deadline: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sleep_base: Option<i64>,
}

impl Lease {
    fn sleep_elapsed(&self, clock: Clock) -> i64 {
        self.sleep_base
            .map(|base| clock.sleep_offset().saturating_sub(base).max(0))
            .unwrap_or(0)
    }

    /// Due when awake uptime reached the lease duration OR the wall clock
    /// moved past the deadline without sleep accounting for the jump (FB-07).
    fn is_due(&self, clock: Clock) -> bool {
        let awake_due = self.uptime_deadline.is_some_and(|d| clock.uptime >= d);
        let wall_due = clock.wall.saturating_sub(self.sleep_elapsed(clock)) >= self.deadline;
        awake_due || wall_due
    }

    fn wait_seconds(&self, clock: Clock) -> i64 {
        let wall_remaining = self
            .deadline
            .saturating_sub(clock.wall.saturating_sub(self.sleep_elapsed(clock)));
        let remaining = self
            .uptime_deadline
            .map(|d| d.saturating_sub(clock.uptime).min(wall_remaining))
            .unwrap_or(wall_remaining);
        remaining.max(1)
    }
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
        // Left by versions that fingerprinted the host network (§94.9, retired
        // in §108.5). Outside the watched queue; arm and disarm remove it.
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

    #[cfg(test)]
    fn arm<T>(&self, uid: u32, deadline: i64, now: i64, capture: impl FnOnce() -> T) -> io::Result<T> {
        self.arm_with_clock(uid, deadline, Clock::wall_only(now), capture)
    }

    fn arm_with_clock<T>(
        &self,
        uid: u32,
        deadline: i64,
        clock: Clock,
        capture: impl FnOnce() -> T,
    ) -> io::Result<T> {
        if self.boot.is_empty()
            || deadline <= clock.wall
            || deadline > clock.wall.saturating_add(MAX_NETWORK_FALLBACK_LEASE_SECONDS)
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
        let lease_seconds = deadline - clock.wall;
        let lease = Lease {
            boot: self.boot.into(),
            uid,
            deadline,
            uptime_deadline: Some(clock.uptime.saturating_add(lease_seconds)),
            sleep_base: Some(clock.sleep_offset()),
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

    #[cfg(test)]
    fn run(
        &self,
        now: impl Fn() -> i64,
        mut wait_until: impl FnMut(i64) -> io::Result<()>,
        probe: impl FnMut() -> io::Result<bool>,
        reset: impl FnMut() -> bool,
        log: impl Fn(&str),
    ) -> io::Result<()> {
        self.run_with_clock(
            || Clock::wall_only(now()),
            |seconds| wait_until(now().saturating_add(seconds)),
            || true,
            probe,
            reset,
            log,
        )
    }

    fn run_with_clock(
        &self,
        clock: impl Fn() -> Clock,
        mut wait_for: impl FnMut(i64) -> io::Result<()>,
        mut physical_up: impl FnMut() -> bool,
        mut probe: impl FnMut() -> io::Result<bool>,
        mut reset: impl FnMut() -> bool,
        log: impl Fn(&str),
    ) -> io::Result<()> {
        struct WakeGrace {
            woke_at: i64,
            physical_since: Option<i64>,
        }
        let mut last_sleep_offset: Option<i64> = None;
        let mut wake_grace: Option<WakeGrace> = None;
        loop {
            let (lease, observed) = {
                let _lock = self.lock(false)?;
                let Some(current) = self.current()? else {
                    return Ok(());
                };
                current
            };
            let now = clock();
            let sleep_offset = now.sleep_offset();
            let baseline = last_sleep_offset.unwrap_or_else(|| lease.sleep_base.unwrap_or(sleep_offset));
            if sleep_offset.saturating_sub(baseline) >= WAKE_SLEEP_THRESHOLD {
                wake_grace = Some(WakeGrace { woke_at: now.uptime, physical_since: None });
            }
            last_sleep_offset = Some(sleep_offset);

            if !lease.is_due(now) {
                wait_for(lease.wait_seconds(now))?;
                continue;
            }

            if let Some(mut grace) = wake_grace.take() {
                if physical_up() {
                    let since = *grace.physical_since.get_or_insert(now.uptime);
                    let settled = now.uptime.saturating_sub(since);
                    if settled < WAKE_PHYSICAL_SETTLE_SECONDS {
                        wake_grace = Some(grace);
                        wait_for((WAKE_PHYSICAL_SETTLE_SECONDS - settled).min(WAKE_POLL_SECONDS))?;
                        continue;
                    }
                } else {
                    grace.physical_since = None;
                    let waited = now.uptime.saturating_sub(grace.woke_at);
                    if waited < WAKE_MAX_WAIT_SECONDS {
                        wake_grace = Some(grace);
                        wait_for((WAKE_MAX_WAIT_SECONDS - waited).min(WAKE_POLL_SECONDS))?;
                        continue;
                    }
                }
            }

            let online = probe();
            let _lock = self.lock(false)?;
            let Some((current, file)) = self.current()? else {
                return Ok(());
            };
            // Keep the original fd open so its inode cannot be reused during
            // the probe. A cancel and a rearm with the same deadline is new.
            if file.metadata()?.ino() != observed.metadata()?.ino() || !current.is_due(clock()) {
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

    const DIRECTORY: &str = "/Library/Application Support/AlwaysConnect/network-fallback";
    const JOB: &str = "system/com.alwaysconnect.app.network-fallback";

    pub fn now() -> i64 {
        unsafe { libc::time(std::ptr::null_mut()) }
    }

    fn clock_seconds(id: libc::clockid_t, fallback: i64) -> i64 {
        let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        if unsafe { libc::clock_gettime(id, &mut ts) } == 0 {
            ts.tv_sec as i64
        } else {
            fallback
        }
    }

    fn clock() -> Clock {
        let wall = now();
        let continuous = clock_seconds(libc::CLOCK_MONOTONIC, wall);
        let uptime = clock_seconds(libc::CLOCK_UPTIME_RAW, continuous);
        Clock { wall, continuous, uptime }
    }

    fn physical_up() -> bool {
        crate::physical_path::services()
            .is_some_and(|list| crate::physical_path::current(&list, "").is_some())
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
        store.arm_with_clock(uid, deadline, clock(), || ())
    }

    pub fn disarm(boot: &str, uid: u32) -> io::Result<()> {
        store(boot)?.disarm(uid, || ()).map(|_| ())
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
            store.run_with_clock(
                clock,
                |seconds| watch.wait_for(seconds),
                physical_up,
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
    /// Upper bound on one wait while a lease is armed (DESIGN §89.9).
    const WALL_CLOCK_RECHECK_SECONDS: libc::time_t = 10;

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

        fn wait_for(&self, seconds: i64) -> io::Result<()> {
            // Bound each wait so a forward wall-clock jump (FB-07) or a wake
            // from sleep is noticed promptly, while EVFILT_VNODE wakes at once
            // when disarm removes deadline.json.
            let timeout = libc::timespec {
                tv_sec: seconds.clamp(1, WALL_CLOCK_RECHECK_SECONDS) as libc::time_t,
                tv_nsec: 0,
            };
            let mut event = std::mem::MaybeUninit::<libc::kevent>::uninit();
            let count = unsafe {
                libc::kevent(
                    self.queue.as_raw_fd(),
                    std::ptr::null(),
                    0,
                    event.as_mut_ptr(),
                    1,
                    &timeout,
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
    fn macos_watch_can_wake_for_removal_and_for_the_wait_duration() {
        use std::os::unix::fs::PermissionsExt;
        use std::time::Duration;

        let directory = tempfile::tempdir().unwrap();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let record = directory.path().join("deadline.json");
        File::create(&record).unwrap();
        let watch = Watch::new(directory.path()).unwrap();
        fs::remove_file(&record).unwrap();
        let start = now();
        watch.wait_for(4).unwrap();
        assert!(now() < start + 4, "record removal did not wake the worker");

        // Bound the test even if the kernel wait regresses.
        let (done, cancelled) = std::sync::mpsc::channel();
        let wake_file = record.clone();
        let watchdog = std::thread::spawn(move || {
            if cancelled.recv_timeout(Duration::from_secs(4)).is_err() {
                File::create(wake_file).unwrap();
                return false;
            }
            true
        });
        let before = now();
        watch.wait_for(1).unwrap();
        let _ = done.send(());
        assert!(
            watchdog.join().unwrap(),
            "wait did not return after its duration"
        );
        assert!(now() >= before + 1, "wait returned early");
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
    fn keeps_the_lease_until_disarm_finishes_and_clears_an_old_fingerprint() {
        let temp = fixture();
        let store = Store { directory: temp.path(), boot: "test-boot" };
        fs::write(store.fingerprint_path(), b"{}").unwrap();
        store.arm(UID, 20, 10, || ()).unwrap();
        assert!(!store.fingerprint_path().exists(), "arm removes a fingerprint left by an older version");
        assert_eq!(store.disarm(UID + 1, || unreachable!()).unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        assert!(store.path().exists());
        fs::write(store.fingerprint_path(), b"{}").unwrap();
        let blocked = || {
            assert!(store.path().exists());
            assert_eq!(store.arm(UID, 30, 20, || ()).unwrap_err().kind(), io::ErrorKind::WouldBlock);
            assert_eq!(store.disarm(UID, || ()).unwrap_err().kind(), io::ErrorKind::WouldBlock);
        };
        store.disarm(UID, blocked).unwrap().unwrap();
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
    fn a_forward_clock_jump_during_a_wait_expires_at_the_next_recheck() {
        let temp = fixture();
        let store = Store {
            directory: temp.path(),
            boot: "test-boot",
        };
        store.arm(UID, 150, 10, || ()).unwrap();
        let time = Cell::new(10);
        let waits = Cell::new(0);
        let probes = Cell::new(0);
        store
            .run(
                || time.get(),
                |deadline| {
                    // The recheck returns before the deadline; meanwhile the
                    // wall clock moved two hours ahead.
                    assert_eq!(deadline, 150);
                    waits.set(waits.get() + 1);
                    time.set(time.get() + 7200);
                    Ok(())
                },
                || {
                    probes.set(probes.get() + 1);
                    Ok(true)
                },
                || panic!("an online expiry must not reset the network"),
                |_| {},
            )
            .unwrap();
        assert_eq!((waits.get(), probes.get()), (1, 1));
        assert!(!store.path().exists());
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

    #[test]
    fn sleep_longer_than_lease_does_not_expire_or_reset_on_wake() {
        let temp = fixture();
        let store = Store { directory: temp.path(), boot: "test-boot" };
        let start = Clock { wall: 1000, continuous: 500, uptime: 500 };
        store.arm_with_clock(UID, 1450, start, || ()).unwrap();
        let current = Cell::new(start);
        let step = Cell::new(0);
        store
            .run_with_clock(
                || current.get(),
                |seconds| {
                    step.set(step.get() + 1);
                    if step.get() == 1 {
                        // Lid closes for 1000 s: wall and continuous advance, uptime freezes.
                        assert_eq!(seconds, 450);
                        current.set(Clock { wall: 2000, continuous: 1500, uptime: 500 });
                    } else {
                        // Still 450 s of awake lease left; the test wakes and disarms.
                        assert_eq!(seconds, 450);
                        store.disarm(UID, || ()).unwrap();
                    }
                    Ok(())
                },
                || false,
                || panic!("sleep must not trigger a probe before awake lease expires"),
                || panic!("sleep must not reset the network on wake"),
                |_| {},
            )
            .unwrap();
        assert_eq!(step.get(), 2);
        assert!(!store.path().exists());
    }

    #[test]
    fn expiry_after_wake_waits_for_physical_network_settle_before_probing() {
        let temp = fixture();
        let store = Store { directory: temp.path(), boot: "test-boot" };
        let start = Clock { wall: 1000, continuous: 500, uptime: 500 };
        store.arm_with_clock(UID, 1060, start, || ()).unwrap();
        let current = Cell::new(start);
        let step = Cell::new(0);
        let probed_at_uptime = Cell::new(0);
        store
            .run_with_clock(
                || current.get(),
                |seconds| {
                    step.set(step.get() + 1);
                    let mut c = current.get();
                    if step.get() == 1 {
                        // Awake 55 s, then sleep 600 s, then wake with 5 s of lease left.
                        c = Clock { wall: 1655, continuous: 1155, uptime: 555 };
                    } else {
                        c.wall += seconds;
                        c.continuous += seconds;
                        c.uptime += seconds;
                    }
                    current.set(c);
                    Ok(())
                },
                // Physical Wi-Fi is absent for 8 s after wake, then comes back at uptime 568.
                || current.get().uptime >= 568,
                || {
                    probed_at_uptime.set(current.get().uptime);
                    Ok(true)
                },
                || panic!("recovered connection after wake settle must not reset"),
                |_| {},
            )
            .unwrap();
        assert!(
            probed_at_uptime.get() >= 568 + WAKE_PHYSICAL_SETTLE_SECONDS,
            "probed too early at uptime {} before physical network settled",
            probed_at_uptime.get()
        );
        assert!(!store.path().exists());
    }

    #[test]
    fn expiry_after_wake_still_recovers_if_physical_network_never_returns() {
        let temp = fixture();
        let store = Store { directory: temp.path(), boot: "test-boot" };
        let start = Clock { wall: 1000, continuous: 500, uptime: 500 };
        store.arm_with_clock(UID, 1060, start, || ()).unwrap();
        let current = Cell::new(Clock { wall: 1660, continuous: 1160, uptime: 560 });
        let resets = Cell::new(0);
        let probed_at = Cell::new(0);
        store
            .run_with_clock(
                || current.get(),
                |seconds| {
                    let mut c = current.get();
                    c.wall += seconds;
                    c.continuous += seconds;
                    c.uptime += seconds;
                    current.set(c);
                    Ok(())
                },
                || false,
                || {
                    probed_at.set(current.get().uptime);
                    Ok(false)
                },
                || {
                    resets.set(resets.get() + 1);
                    false
                },
                |_| {},
            )
            .unwrap();
        assert!(probed_at.get() >= 560 + WAKE_MAX_WAIT_SECONDS);
        assert_eq!(resets.get(), 1);
        assert!(!store.path().exists());
    }

    #[test]
    fn forward_wall_clock_jump_without_sleep_still_expires_like_fb07() {
        let temp = fixture();
        let store = Store { directory: temp.path(), boot: "test-boot" };
        let start = Clock { wall: 1000, continuous: 500, uptime: 500 };
        store.arm_with_clock(UID, 1150, start, || ()).unwrap();
        let current = Cell::new(start);
        let waits = Cell::new(0);
        let probes = Cell::new(0);
        store
            .run_with_clock(
                || current.get(),
                |_| {
                    waits.set(waits.get() + 1);
                    // Wall clock jumped +2h while continuous and uptime only moved 10 s (no sleep).
                    current.set(Clock { wall: 8210, continuous: 510, uptime: 510 });
                    Ok(())
                },
                || true,
                || {
                    probes.set(probes.get() + 1);
                    Ok(true)
                },
                || panic!("online clock-jump expiry must not reset"),
                |_| {},
            )
            .unwrap();
        assert_eq!((waits.get(), probes.get()), (1, 1));
        assert!(!store.path().exists());
    }

    #[test]
    fn persisted_file_deadline_json_seven_faults() {
        use std::os::unix::fs::PermissionsExt;
        let non_root = unsafe { libc::geteuid() != 0 };
        let modes = ["corrupt", "truncated", "empty", "legacy", "future", "ro", "powerloss"];
        for mode in modes {
            let dir = fixture();
            let store = Store { directory: dir.path(), boot: "boot-1" };
            let pending = store.pending();
            std::fs::create_dir_all(&pending).unwrap();
            std::fs::set_permissions(&pending, std::fs::Permissions::from_mode(0o700)).unwrap();
            let path = store.path();
            match mode {
                "corrupt" => {
                    std::fs::write(&path, b"not-json").unwrap();
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
                }
                "truncated" => {
                    std::fs::write(&path, b"{\"boot\":\"boot-1\",\"uid\":").unwrap();
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
                }
                "empty" => {
                    std::fs::write(&path, b"").unwrap();
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
                }
                "legacy" => {
                    // Legacy lease without monotonic uptime/sleep fields + legacy host-network.json.
                    std::fs::write(&path, r#"{"boot":"boot-1","uid":501,"deadline":9999999999}"#).unwrap();
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
                    std::fs::write(store.fingerprint_path(), b"{}").unwrap();
                }
                "future" => {
                    std::fs::write(
                        &path,
                        r#"{"boot":"boot-1","uid":501,"deadline":9999999999,"futurePolicy":"strict"}"#,
                    )
                    .unwrap();
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
                }
                "ro" => {
                    if non_root {
                        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
                    }
                }
                "powerloss" => {
                    std::fs::write(&path, r#"{"boot":"boot-1","uid":501,"deadline":9999999999}"#).unwrap();
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
                    std::fs::write(dir.path().join(".deadline.12345"), b"{\"boot\":\"boot-").unwrap();
                }
                _ => unreachable!(),
            }

            match mode {
                "corrupt" | "truncated" | "empty" => {
                    assert!(store.current().unwrap().is_none(), "{mode}: unreadable deadline must be cleared");
                    assert!(!path.exists(), "{mode}: unreadable deadline.json deleted");
                    // Rebuilds cleanly on next arm.
                    store.arm(501, 2000, 1000, || ()).unwrap();
                    assert!(store.current().unwrap().is_some());
                }
                "legacy" => {
                    assert!(store.current().unwrap().is_some());
                    store.disarm(501, || ()).unwrap();
                    assert!(!store.fingerprint_path().exists(), "legacy host-network.json cleaned up");
                }
                "future" | "powerloss" => {
                    assert!(store.current().unwrap().is_some(), "{mode}: valid lease preserved");
                }
                "ro" if non_root => {
                    assert!(store.arm(501, 2000, 1000, || ()).is_err(), "read-only root must reject arm");
                    let _ = std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700));
                }
                _ => {}
            }
        }
    }

    #[test]
    fn backward_wall_clock_jump_still_expires_on_awake_uptime() {
        let temp = fixture();
        let store = Store { directory: temp.path(), boot: "test-boot" };
        let start = Clock { wall: 10_000, continuous: 500, uptime: 500 };
        store.arm_with_clock(UID, 10_060, start, || ()).unwrap();
        // Wall clock jumps backward by 1 hour (-3600s) right after arming.
        let current = Cell::new(Clock { wall: 6_400, continuous: 500, uptime: 500 });
        let max_wait = Cell::new(0i64);
        let probes = Cell::new(0);
        store
            .run_with_clock(
                || current.get(),
                |seconds| {
                    max_wait.set(max_wait.get().max(seconds));
                    let mut c = current.get();
                    c.wall += seconds;
                    c.continuous += seconds;
                    c.uptime += seconds;
                    current.set(c);
                    Ok(())
                },
                || true,
                || {
                    probes.set(probes.get() + 1);
                    Ok(true)
                },
                || panic!("online backward clock jump must not reset"),
                |_| {},
            )
            .unwrap();
        assert!(
            max_wait.get() <= 60,
            "backward clock jump inflated fallback wait to {}s instead of 60s",
            max_wait.get()
        );
        assert_eq!(probes.get(), 1);
        assert!(!store.path().exists());
    }

    #[test]
    fn repeated_dark_wakes_do_not_falsely_reset_or_starve_lease() {
        let temp = fixture();
        let store = Store { directory: temp.path(), boot: "test-boot" };
        let start = Clock { wall: 1_000, continuous: 500, uptime: 500 };
        store.arm_with_clock(UID, 1_060, start, || ()).unwrap();
        let current = Cell::new(start);
        let dark_wakes = Cell::new(0);
        let probed_at_uptime = Cell::new(0);
        store
            .run_with_clock(
                || current.get(),
                |seconds| {
                    let mut c = current.get();
                    if dark_wakes.get() < 10 {
                        // Each dark wake: Mac slept 180s and woke briefly for 5s with Wi-Fi still off.
                        dark_wakes.set(dark_wakes.get() + 1);
                        c.wall += 185;
                        c.continuous += 185;
                        c.uptime += 5;
                    } else {
                        c.wall += seconds;
                        c.continuous += seconds;
                        c.uptime += seconds;
                    }
                    current.set(c);
                    Ok(())
                },
                // Physical network is absent across all 10 dark wakes and returns after full wake.
                || dark_wakes.get() >= 10 && current.get().uptime >= 565,
                || {
                    probed_at_uptime.set(current.get().uptime);
                    Ok(true)
                },
                || panic!("repeated dark wakes must not falsely trigger network reset"),
                |_| {},
            )
            .unwrap();
        assert_eq!(dark_wakes.get(), 10);
        assert!(
            probed_at_uptime.get() >= 565 + WAKE_PHYSICAL_SETTLE_SECONDS,
            "probed too early after repeated dark wakes at uptime {}",
            probed_at_uptime.get()
        );
        assert!(!store.path().exists());
    }

    #[test]
    fn deadline_json_corrupt_truncated_oversized_and_foreign_boot_are_discarded() {
        use std::os::unix::fs::PermissionsExt;
        let temp = fixture();
        let store = Store { directory: temp.path(), boot: "boot-current" };
        let huge = vec![b'x'; (MAX_RECORD_BYTES as usize) + 64];
        let cases: &[&[u8]] = &[
            b"",
            b"{",
            b"not-json",
            b"{\"boot\":\"boot-other\",\"uid\":501,\"deadline\":9999999}",
            b"{\"boot\":\"boot-current\",\"uid\":501,\"deadline\":0}",
            &huge,
        ];
        for bad in cases {
            fs::write(store.path(), bad).unwrap();
            fs::set_permissions(store.path(), fs::Permissions::from_mode(0o600)).unwrap();
            let loaded = store.current().expect("corrupt deadline.json must not error");
            assert!(loaded.is_none(), "invalid deadline.json must be rejected");
            assert!(!store.path().exists(), "invalid deadline.json must be removed");
        }
    }
}
