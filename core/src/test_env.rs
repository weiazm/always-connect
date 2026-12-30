//! Gate for non-root test environment variable overrides (DESIGN.md §149).
//!
//! Production App binaries never honor test-only environment variables unless
//! a root-owned, non-user-writable marker file exists at [`MARKER_PATH`] with
//! exact magic content [`MARKER_MAGIC`] (created only by VM guest fixtures;
//! never created by the App or install scripts). Local test builds opt in at
//! compile time via `#[cfg(any(test, feature = "test-stubs"))]` (Rust) or
//! `-D ALWAYSCONNECT_TEST_ENV` (Swift).

use std::ffi::CString;
use std::fs::File;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::FromRawFd;
use std::path::{Path, PathBuf};

/// System marker created only by VM guest root fixtures when exercising the
/// signed production App against isolated loopback feeds / scratch geo dirs.
pub const MARKER_PATH: &str = "/Library/Application Support/AlwaysConnect-test-env";

/// Exact required marker content (prevents matching arbitrary or empty files).
pub const MARKER_MAGIC: &[u8] = b"alwaysconnect-test-env-v1\n";

/// Returns whether non-root test environment overrides are currently allowed.
pub fn overrides_allowed() -> bool {
    #[cfg(any(test, feature = "test-stubs"))]
    {
        true
    }
    #[cfg(not(any(test, feature = "test-stubs")))]
    {
        overrides_allowed_for_production()
    }
}

/// Checks the production root-owned marker at [`MARKER_PATH`].
pub fn overrides_allowed_for_production() -> bool {
    verify_marker_at(Path::new(MARKER_PATH), 0, 0, true)
}

/// Verifies that `path` is a non-symlink regular file owned by
/// `expected_uid:expected_gid`, not group/world-writable or special-mode,
/// containing [`MARKER_MAGIC`], and (when `check_parents` is true) that every
/// ancestor directory from `/` down to `path.parent()` is a non-symlink
/// directory owned by `expected_uid` and not group/world-writable.
pub(crate) fn verify_marker_at(
    path: &Path,
    expected_uid: u32,
    expected_gid: u32,
    check_parents: bool,
) -> bool {
    if !path.is_absolute() {
        return false;
    }
    if check_parents {
        let Some(parent) = path.parent() else {
            return false;
        };
        if !verify_parent_chain(parent, expected_uid) {
            return false;
        }
    }
    verify_marker_file(path, expected_uid, expected_gid)
}

fn verify_parent_chain(parent: &Path, expected_uid: u32) -> bool {
    let mut cur = PathBuf::new();
    for component in parent.components() {
        cur.push(component);
        let Ok(c_path) = CString::new(cur.as_os_str().as_bytes()) else {
            return false;
        };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::lstat(c_path.as_ptr(), &mut st) } != 0 {
            return false;
        }
        let ftype = st.st_mode & libc::S_IFMT;
        if ftype != libc::S_IFDIR {
            return false;
        }
        if st.st_uid != expected_uid {
            return false;
        }
        // Reject group-writable or world-writable ancestor directories.
        if (st.st_mode & 0o022) != 0 {
            return false;
        }
    }
    true
}

fn verify_marker_file(path: &Path, expected_uid: u32, expected_gid: u32) -> bool {
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
    let fd = unsafe { libc::open(c_path.as_ptr(), flags) };
    if fd < 0 {
        return false;
    }
    // SAFETY: `fd` is a freshly opened valid file descriptor owned exclusively here.
    let mut file = unsafe { File::from_raw_fd(fd) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return false;
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return false;
    }
    if st.st_uid != expected_uid || st.st_gid != expected_gid {
        return false;
    }
    // Reject setuid/setgid/sticky and any group/world write permission.
    if (st.st_mode & 0o7022) != 0 {
        return false;
    }
    if st.st_size != MARKER_MAGIC.len() as libc::off_t {
        return false;
    }
    let mut buf = [0u8; 64];
    let limit = (MARKER_MAGIC.len() + 1).min(buf.len());
    let mut total = 0usize;
    loop {
        match file.read(&mut buf[total..limit]) {
            Ok(0) => break,
            Ok(n) => {
                total += n;
                if total >= limit {
                    break;
                }
            }
            Err(_) => return false,
        }
    }
    &buf[..total] == MARKER_MAGIC
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};

    fn current_ids() -> (u32, u32) {
        unsafe { (libc::geteuid(), libc::getegid()) }
    }

    fn write_valid_marker(path: &Path, mode: u32) {
        fs::write(path, MARKER_MAGIC).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn accepts_valid_marker_with_0644_and_0444() {
        let dir = tempfile::tempdir().unwrap();
        let (uid, gid) = current_ids();
        let p644 = dir.path().join("m644");
        write_valid_marker(&p644, 0o644);
        assert!(verify_marker_at(&p644, uid, gid, false));

        let p444 = dir.path().join("m444");
        write_valid_marker(&p444, 0o444);
        assert!(verify_marker_at(&p444, uid, gid, false));
    }

    #[test]
    fn rejects_missing_directory_and_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let (uid, gid) = current_ids();

        assert!(!verify_marker_at(&dir.path().join("missing"), uid, gid, false));

        let sub = dir.path().join("subdir");
        fs::create_dir(&sub).unwrap();
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(!verify_marker_at(&sub, uid, gid, false));

        let target = dir.path().join("real");
        write_valid_marker(&target, 0o644);
        let link = dir.path().join("link");
        symlink(&target, &link).unwrap();
        assert!(!verify_marker_at(&link, uid, gid, false));
    }

    #[test]
    fn rejects_writable_modes_wrong_owner_and_bad_content() {
        let dir = tempfile::tempdir().unwrap();
        let (uid, gid) = current_ids();

        for bad_mode in [0o664, 0o666, 0o646, 0o622] {
            let p = dir.path().join(format!("m-{bad_mode:o}"));
            write_valid_marker(&p, bad_mode);
            assert!(!verify_marker_at(&p, uid, gid, false), "mode {bad_mode:o} must fail");
        }

        let valid = dir.path().join("valid");
        write_valid_marker(&valid, 0o644);
        assert!(!verify_marker_at(&valid, uid.wrapping_add(1), gid, false));
        assert!(!verify_marker_at(&valid, uid, gid.wrapping_add(1), false));

        for bad in [&b""[..], b"alwaysconnect-test-env-v1", b"alwaysconnect-test-env-v1\n\n", b"wrong\n"] {
            let p = dir.path().join("bad-content");
            fs::write(&p, bad).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(!verify_marker_at(&p, uid, gid, false));
        }
    }

    #[test]
    fn parent_chain_rejects_symlink_and_writable_dir() {
        let dir = tempfile::tempdir().unwrap();
        let (uid, _gid) = current_ids();
        let real_parent = dir.path().join("real_parent");
        fs::create_dir(&real_parent).unwrap();
        fs::set_permissions(&real_parent, fs::Permissions::from_mode(0o755)).unwrap();

        let link_parent = dir.path().join("link_parent");
        symlink(&real_parent, &link_parent).unwrap();
        assert!(!verify_parent_chain(&link_parent, uid));

        let writable_parent = dir.path().join("writable_parent");
        fs::create_dir(&writable_parent).unwrap();
        fs::set_permissions(&writable_parent, fs::Permissions::from_mode(0o775)).unwrap();
        assert!(!verify_parent_chain(&writable_parent, uid));
    }

    #[test]
    fn production_marker_is_absent_by_default() {
        // Production builds never create MARKER_PATH on normal machines.
        if !Path::new(MARKER_PATH).exists() {
            assert!(!overrides_allowed_for_production());
        }
    }
}
