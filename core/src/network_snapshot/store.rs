use super::{Reason, Snapshot};
use std::ffi::{CStr, CString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

const MAX_FILES: usize = 20;
const RATE: &CStr = c"rate.json";

pub(crate) struct Store {
    path: PathBuf,
    directory: File,
}

impl Store {
    pub(crate) fn open_history(path: &Path) -> io::Result<Self> {
        let directory = OpenOptions::new().read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC).open(path)?;
        let metadata = directory.metadata()?;
        if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o022 != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(Self { path: path.into(), directory })
    }

    pub(crate) fn lock(&self) -> io::Result<()> {
        loop {
            if unsafe { libc::flock(self.directory.as_raw_fd(), libc::LOCK_EX) } == 0 { return Ok(()); }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted { return Err(error); }
        }
    }
    pub(super) fn open(support: &Path) -> io::Result<Self> {
        let parent = private_dir(support)?;
        let path = support.join("incidents");
        if let Err(error) = fs::DirBuilder::new().mode(0o700).create(&path) {
            if error.kind() != io::ErrorKind::AlreadyExists {
                return Err(error);
            }
        }
        let directory = private_dir(&path)?;
        drop(parent);
        Ok(Self { path, directory })
    }

    pub(super) fn limiter(&self) -> io::Result<Limiter> {
        match self.read(RATE, 4096) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|_| io::ErrorKind::InvalidData.into()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Limiter::default()),
            Err(error) => Err(error),
        }
    }

    pub(super) fn update_limiter(&self, limiter: &Limiter) -> io::Result<()> {
        self.write_atomic(RATE, &serde_json::to_vec(limiter)?)
    }

    pub(super) fn save(&self, snapshot: &Snapshot) -> io::Result<()> {
        let name = CString::new(format!("{:020}-{}.txt", snapshot.at_ms, snapshot.id)).unwrap();
        self.write_atomic(&name, snapshot.text.as_bytes())?;
        let files = self.names()?;
        let remove = files.len().saturating_sub(MAX_FILES);
        for file in files.into_iter().take(remove) {
            let file = CString::new(file).unwrap();
            if unsafe { libc::unlinkat(self.directory.as_raw_fd(), file.as_ptr(), 0) } < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    fn names(&self) -> io::Result<Vec<String>> {
        let mut files = fs::read_dir(&self.path)?
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().into_string().ok())
            .filter(|name| incident_name(name))
            .collect::<Vec<_>>();
        files.sort_unstable();
        Ok(files)
    }

    pub(super) fn snapshots(&self, last: usize, id: Option<&str>) -> Vec<Snapshot> {
        self.names().unwrap_or_default().into_iter().rev().filter_map(|name| {
            let (time, stored_id) = name.strip_suffix(".txt")?.split_once('-')?;
            if id.is_some_and(|id| id != stored_id) { return None; }
            let file = CString::new(name.as_str()).ok()?;
            let text = String::from_utf8(self.read(&file, super::MAX_BYTES).ok()?).ok()?;
            Some(Snapshot { at_ms: time.parse().ok()?, id: stored_id.into(), text })
        }).take(last.clamp(1, MAX_FILES)).collect()
    }

    fn open_at(&self, name: &CStr, flags: libc::c_int) -> io::Result<File> {
        let fd = unsafe { libc::openat(self.directory.as_raw_fd(), name.as_ptr(),
            flags | libc::O_CLOEXEC | libc::O_NOFOLLOW, 0o600) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    pub(crate) fn read(&self, name: &CStr, max: usize) -> io::Result<Vec<u8>> {
        let file = self.open_at(name, libc::O_RDONLY | libc::O_NONBLOCK)?;
        let info = file.metadata()?;
        if !info.is_file() || !owner_only(&info) || info.nlink() != 1 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let mut bytes = Vec::new();
        file.take(max as u64 + 1).read_to_end(&mut bytes)?;
        if bytes.len() > max {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(bytes)
    }

    pub(crate) fn write_atomic(&self, name: &CStr, bytes: &[u8]) -> io::Result<()> {
        let temporary = CString::new(format!(".write-{}", random_id()?)).unwrap();
        let mut file = self.open_at(&temporary, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL)?;
        let fd = self.directory.as_raw_fd();
        let result = file.write_all(bytes).and_then(|()| file.sync_all()).and_then(|()| {
            if unsafe { libc::renameat(fd, temporary.as_ptr(), fd, name.as_ptr()) } == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        });
        if result.is_err() {
            unsafe { libc::unlinkat(fd, temporary.as_ptr(), 0) };
        }
        result
    }
}

fn incident_name(name: &str) -> bool {
    let Some((time, id)) = name.strip_suffix(".txt").and_then(|value| value.split_once('-')) else { return false };
    time.len() == 20 && time.bytes().all(|byte| byte.is_ascii_digit())
        && id.len() == 8 && id.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn owner_only(info: &fs::Metadata) -> bool {
    info.uid() == unsafe { libc::geteuid() } && info.mode() & 0o077 == 0
}

fn private_dir(path: &Path) -> io::Result<File> {
    let directory = OpenOptions::new().read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC).open(path)?;
    if !owner_only(&directory.metadata()?) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(directory)
}

pub(super) fn random_id() -> io::Result<String> {
    let mut bytes = [0u8; 4];
    if unsafe { libc::getentropy(bytes.as_mut_ptr().cast(), bytes.len()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(format!("{:08x}", u32::from_ne_bytes(bytes)))
}

#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
pub(super) struct Limiter {
    admissions: Vec<(u64, Reason)>,
    #[serde(skip)]
    skipped: u64,
}

impl Limiter {
    pub(super) fn skip(&mut self) {
        self.skipped = self.skipped.saturating_add(1);
    }

    pub(super) fn admit(&mut self, now: u64, reason: Reason) -> Option<u64> {
        const MINUTE: u64 = 60_000;
        const HOUR: u64 = 60 * MINUTE;
        const DAY: u64 = 24 * HOUR;
        self.admissions.retain(|(at, _)| now.saturating_sub(*at) < DAY);
        if self.admissions.len() >= 30
            || self.admissions.iter().filter(|(at, _)| now.saturating_sub(*at) < HOUR).count() >= 6
            || self.admissions.iter().any(|(at, prior)| *prior == reason && now.saturating_sub(*at) < 5 * MINUTE)
        {
            self.skip();
            return None;
        }
        self.admissions.push((now, reason));
        Some(std::mem::take(&mut self.skipped))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retains_only_the_twenty_newest_private_files_and_refuses_symlinks() {
        use std::os::unix::fs::PermissionsExt;
        let support = tempfile::tempdir().unwrap();
        fs::set_permissions(support.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        let link = support.path().join("incidents");
        std::os::unix::fs::symlink(elsewhere.path(), &link).unwrap();
        assert!(Store::open(support.path()).is_err());
        fs::remove_file(&link).unwrap();
        let store = Store::open(support.path()).unwrap();
        for at_ms in 1..=22 {
            store.save(&Snapshot { at_ms, id: "ab01cd23".into(), text: "test".into() }).unwrap();
        }
        let mut entries = fs::read_dir(&link).unwrap().map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect::<Vec<_>>();
        entries.sort_unstable();
        assert_eq!(entries.len(), 20);
        assert_eq!(entries.first().unwrap(), "00000000000000000003-ab01cd23.txt");
        assert_eq!(store.directory.metadata().unwrap().mode() & 0o777, 0o700);
        assert_eq!(fs::metadata(link.join(entries.last().unwrap())).unwrap().mode() & 0o777, 0o600);
    }

    #[test]
    fn applies_each_rolling_limit_and_carries_forward_skips() {
        let mut limiter = Limiter::default();
        let minute = 60_000;
        assert_eq!(limiter.admit(0, Reason::Manual), Some(0));
        assert_eq!(limiter.admit(4 * minute, Reason::Manual), None);
        assert_eq!(limiter.admit(5 * minute, Reason::Manual), Some(1));
        for slot in 2..6 {
            assert_eq!(limiter.admit(slot * 5 * minute, Reason::Manual), Some(0));
        }
        assert_eq!(limiter.admit(59 * minute, Reason::RouterArpFailure), None);
        assert_eq!(limiter.admit(60 * minute, Reason::RouterArpFailure), Some(1));
        let mut limiter = Limiter::default();
        for hour in 0..5 {
            for slot in 0..6 {
                assert_eq!(limiter.admit((hour * 60 + slot * 5) * minute, Reason::Manual), Some(0));
            }
        }
        assert_eq!(limiter.admit(23 * 60 * minute, Reason::Manual), None);
        assert_eq!(limiter.admit(24 * 60 * minute, Reason::Manual), Some(1));
    }

    #[test]
    fn persisted_file_incidents_and_rate_seven_faults() {
        use std::os::unix::fs::PermissionsExt;
        let non_root = unsafe { libc::geteuid() != 0 };
        let modes = ["corrupt", "truncated", "empty", "legacy", "future", "ro", "powerloss"];
        for mode in modes {
            let dir = tempfile::tempdir().unwrap();
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
            let incidents = dir.path().join("incidents");
            std::fs::create_dir_all(&incidents).unwrap();
            std::fs::set_permissions(&incidents, std::fs::Permissions::from_mode(0o700)).unwrap();
            let rate = incidents.join("rate.json");
            let snap = incidents.join("00000000001700000000-abcd1234.txt");
            match mode {
                "corrupt" => {
                    std::fs::write(&rate, b"{broken").unwrap();
                    std::fs::set_permissions(&rate, std::fs::Permissions::from_mode(0o600)).unwrap();
                    std::fs::write(&snap, &[0xff, 0xfe, 0x00]).unwrap();
                    std::fs::set_permissions(&snap, std::fs::Permissions::from_mode(0o600)).unwrap();
                }
                "truncated" => {
                    std::fs::write(&rate, b"{\"admissions\":").unwrap();
                    std::fs::set_permissions(&rate, std::fs::Permissions::from_mode(0o600)).unwrap();
                }
                "empty" => {
                    std::fs::write(&rate, b"").unwrap();
                    std::fs::set_permissions(&rate, std::fs::Permissions::from_mode(0o600)).unwrap();
                }
                "legacy" => {
                    // Older/incomplete JSON missing required fields: must fail cleanly and rebuild via update_limiter.
                    std::fs::write(&rate, b"{}").unwrap();
                    std::fs::set_permissions(&rate, std::fs::Permissions::from_mode(0o600)).unwrap();
                }
                "future" => {
                    std::fs::write(&rate, b"{\"admissions\":[],\"futureField\":true}").unwrap();
                    std::fs::set_permissions(&rate, std::fs::Permissions::from_mode(0o600)).unwrap();
                }
                "ro" => {
                    if non_root {
                        std::fs::set_permissions(&incidents, std::fs::Permissions::from_mode(0o500)).unwrap();
                    }
                }
                "powerloss" => {
                    std::fs::write(&rate, b"{\"admissions\":[]}").unwrap();
                    std::fs::set_permissions(&rate, std::fs::Permissions::from_mode(0o600)).unwrap();
                    std::fs::write(incidents.join(".write-deadbeef"), b"{\"admissions\":[").unwrap();
                }
                _ => unreachable!(),
            }
            let store = Store::open(dir.path()).unwrap();
            let lim = store.limiter();
            let snaps = store.snapshots(10, None);
            match mode {
                "corrupt" | "truncated" | "empty" | "legacy" => {
                    assert!(lim.is_err(), "{mode}: unreadable/legacy rate.json must fail cleanly");
                    assert!(snaps.is_empty(), "{mode}: non-UTF8 snapshot skipped cleanly");
                    store.update_limiter(&Limiter::default()).unwrap();
                    assert!(store.limiter().is_ok(), "{mode}: update_limiter must rebuild rate.json");
                }
                "future" | "powerloss" => {
                    assert!(lim.is_ok(), "{mode}: compatible rate.json loads cleanly");
                }
                "ro" if non_root => {
                    assert!(store.update_limiter(&Limiter::default()).is_err(), "ro dir rejects write");
                    let _ = std::fs::set_permissions(&incidents, std::fs::Permissions::from_mode(0o700));
                }
                _ => {}
            }
        }
    }
}
