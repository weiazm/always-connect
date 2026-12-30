//! Darwin's Unix socket and file operations behind the DispatchSource shell.
use super::{input, output};
use crate::child_io;
use socket2::{Domain, SockAddr, Socket, Type};
use std::ffi::{c_char, CString};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub struct Listener {
    socket: Socket,
    _directory: File,
    path: PathBuf,
    identity: (u64, u64),
}

impl Listener {
    fn unlink(&self) {
        if fs::symlink_metadata(&self.path).is_ok_and(|stat| {
            stat.file_type().is_socket() && (stat.dev(), stat.ino()) == self.identity
        }) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.unlink();
    }
}

fn address(path: &Path) -> io::Result<SockAddr> {
    // Reject paths that leave no room for the terminator in Darwin's sun_path.
    if path.as_os_str().as_bytes().len() >= 104 {
        return Err(io::Error::from_raw_os_error(libc::ENAMETOOLONG));
    }
    SockAddr::unix(path)
}

fn open_socket() -> io::Result<Socket> {
    let socket = child_io::socket(Domain::UNIX, Type::STREAM, None)?;
    socket.set_nosigpipe(true)?;
    Ok(socket)
}

fn connect(address: &SockAddr) -> io::Result<Socket> {
    let socket = open_socket()?;
    // Set SO_SNDTIMEO before connect(): on macOS, setsockopt after a peer
    // immediately rejects and hangs up returns EINVAL even though the
    // rejection line is buffered to read (DESIGN §152.2).
    socket.set_write_timeout(Some(Duration::from_secs(5)))?;
    socket.connect_timeout(address, Duration::from_secs(2))?;
    Ok(socket)
}

fn listen(path: &Path) -> io::Result<Listener> {
    let address = address(path)?;
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(parent)?;
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(parent)?;
    if directory.metadata()?.uid() != unsafe { libc::geteuid() } {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    // Serializes startup and stale cleanup across app instances. The lock
    // lives on the directory inode, so it needs no separate lock file.
    if unsafe { libc::flock(directory.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(io::Error::last_os_error());
    }
    directory.set_permissions(fs::Permissions::from_mode(0o700))?;
    match fs::symlink_metadata(path) {
        Ok(stat) if stat.file_type().is_socket() && stat.uid() == unsafe { libc::geteuid() } => {
            match connect(&address) {
                Ok(_) => return Err(io::ErrorKind::AddrInUse.into()),
                Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                    fs::remove_file(path)?
                }
                Err(error) => return Err(error),
            }
        }
        Ok(_) => return Err(io::ErrorKind::AlreadyExists.into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let socket = open_socket()?;
    socket.set_nonblocking(true)?;
    socket.bind(&address)?;
    let stat = fs::symlink_metadata(path)?;
    let listener = Listener {
        socket,
        _directory: directory,
        path: path.into(),
        identity: (stat.dev(), stat.ino()),
    };
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    listener.socket.listen(16)?;
    Ok(listener)
}

fn errno(error: &io::Error) -> i32 {
    error.raw_os_error().unwrap_or(libc::EIO)
}

#[no_mangle]
pub extern "C" fn ac_control_listen(path: *const c_char, error: *mut i32) -> *mut Listener {
    let result = input(path)
        .ok_or(io::ErrorKind::InvalidInput.into())
        .and_then(|p| listen(Path::new(p)));
    match result {
        Ok(listener) => Box::into_raw(Box::new(listener)),
        Err(failed) => {
            if !error.is_null() {
                unsafe { *error = errno(&failed) };
            }
            std::ptr::null_mut()
        }
    }
}

#[no_mangle]
pub extern "C" fn ac_control_listener_fd(listener: *const Listener) -> i32 {
    unsafe { &*listener }.socket.as_raw_fd()
}

#[no_mangle]
pub extern "C" fn ac_control_listener_unlink(listener: *const Listener) {
    unsafe { &*listener }.unlink();
}

#[no_mangle]
pub extern "C" fn ac_control_listener_close(listener: *mut Listener) {
    drop(unsafe { Box::from_raw(listener) });
}

#[no_mangle]
pub extern "C" fn ac_control_accept(listener: *const Listener) -> i32 {
    let listener = unsafe { &*listener };
    let result = child_io::creation(|| listener.socket.accept());
    let Ok((socket, _)) = result else {
        return -errno(&result.unwrap_err());
    };
    let result = socket
        .set_nonblocking(true)
        .and_then(|()| socket.set_nosigpipe(true));
    match result {
        Ok(()) => socket.into_raw_fd(),
        Err(error) => -errno(&error),
    }
}

#[no_mangle]
pub extern "C" fn ac_control_connect(path: *const c_char) -> i32 {
    let result = input(path)
        .ok_or(io::ErrorKind::InvalidInput.into())
        .and_then(|path| address(Path::new(path)))
        .and_then(|address| connect(&address));
    match result {
        Ok(socket) => socket.into_raw_fd(),
        Err(error) => -errno(&error),
    }
}

/// The staging file lives beside the destination. Diagnostic exports may
/// replace a regular file owned by the calling user.
fn export(path: &Path, text: &str, replace: bool) -> io::Result<()> {
    let uid = unsafe { libc::geteuid() };
    let previous = if replace {
        match fs::symlink_metadata(path) {
            Ok(info) if info.is_file() && info.uid() == uid => Some((info.dev(), info.ino())),
            Ok(_) => return Err(io::ErrorKind::PermissionDenied.into()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        }
    } else {
        None
    };
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let template = CString::new(
        parent
            .join(".alwaysconnect-export.XXXXXX")
            .as_os_str()
            .as_bytes(),
    )?;
    let mut template = template.into_bytes_with_nul();
    let mut temporary = child_io::creation(|| {
        let fd = unsafe { libc::mkstemp(template.as_mut_ptr().cast()) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let file = unsafe { File::from_raw_fd(fd) };
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } == -1 {
            let error = io::Error::last_os_error();
            unsafe { libc::unlink(template.as_ptr().cast()) };
            return Err(error);
        }
        Ok(file)
    })?;
    let staging = Path::new(std::ffi::OsStr::from_bytes(&template[..template.len() - 1]));
    let result = temporary
        .set_permissions(fs::Permissions::from_mode(0o600))
        .and_then(|()| temporary.write_all(text.as_bytes()))
        .and_then(|()| temporary.sync_all())
        .and_then(|()| {
            if let Some(previous) = previous {
                let current = fs::symlink_metadata(path)?;
                if !current.is_file() || current.uid() != uid || (current.dev(), current.ino()) != previous {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                fs::rename(staging, path)
            } else {
                fs::hard_link(staging, path)
            }
        });
    let _ = fs::remove_file(staging);
    result
}

#[no_mangle]
pub extern "C" fn ac_control_export_file(
    path: *const c_char,
    text: *const c_char,
    replace: u32,
) -> *mut c_char {
    let result = input(path)
        .zip(input(text))
        .ok_or(io::ErrorKind::InvalidInput.into())
        .and_then(|(path, text)| export(Path::new(path), text, replace == 1));
    match result {
        Ok(()) => std::ptr::null_mut(),
        Err(error) => output(error.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::os::unix::net::UnixStream;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };

    #[test]
    fn connect_survives_immediate_peer_rejection_and_hangup() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("control.sock");
        let listener = listen(&sock_path).unwrap();
        let _ = listener.socket.set_nonblocking(false);
        let addr = address(&sock_path).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();

        let server = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                match listener.socket.accept() {
                    Ok((peer, _)) => {
                        let mut stream = UnixStream::from(peer);
                        let _ = stream.write_all(b"{\"ok\":false,\"error\":{\"code\":\"rejected\"}}\n");
                        drop(stream);
                    }
                    Err(_) => break,
                }
            }
        });

        for i in 0..500 {
            let sock = connect(&addr).unwrap_or_else(|e| {
                panic!("attempt {i}: connect failed on immediate peer rejection: {e} (raw={:?})", e.raw_os_error())
            });
            let mut stream = UnixStream::from(sock);
            let mut line = String::new();
            stream.read_to_string(&mut line).unwrap();
            assert!(
                line.contains("\"rejected\""),
                "attempt {i}: expected rejection reply, got {line:?}"
            );
        }

        stop.store(true, Ordering::Release);
        let _ = connect(&addr);
        let _ = server.join();
    }
}
