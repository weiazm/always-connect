use super::{syscall, Tun};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::process::Command;

pub struct LinuxTun(OwnedFd);

impl Tun for LinuxTun {
    fn fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }

    fn read<'a>(&self, buffer: &'a mut [u8]) -> io::Result<&'a mut [u8]> {
        let length =
            syscall(unsafe { libc::read(self.fd(), buffer.as_mut_ptr().cast(), buffer.len()) })?;
        Ok(&mut buffer[..length])
    }

    fn write(&self, packet: &[u8]) -> io::Result<()> {
        syscall(unsafe { libc::write(self.fd(), packet.as_ptr().cast(), packet.len()) }).map(|_| ())
    }
}

/// Open a TUN descriptor with no packet-info header or routes.
pub fn open(name: &str) -> io::Result<LinuxTun> {
    let fd = unsafe { libc::open(c"/dev/net/tun".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (slot, byte) in request.ifr_name[..libc::IFNAMSIZ - 1]
        .iter_mut()
        .zip(name.bytes())
    {
        *slot = byte as libc::c_char;
    }
    request.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;
    if unsafe { libc::ioctl(fd.as_raw_fd(), libc::TUNSETIFF as _, &mut request) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(LinuxTun(fd))
}

/// The Linux egress-gate harness runs with the TUN as its default route.
pub fn open_default(
    name: &str,
    netns: Option<&str>,
    address: &str,
    mtu: &str,
) -> io::Result<LinuxTun> {
    let tun = open(name)?;
    let ip = |namespace: Option<&str>, args: &[&str]| -> io::Result<()> {
        let mut command = Command::new("ip");
        if let Some(namespace) = namespace {
            command.args(["-n", namespace]);
        }
        let status = crate::child_io::status(command.args(args))?;
        if status.success() {
            Ok(())
        } else {
            Err(io::Error::other(format!("ip {args:?} failed")))
        }
    };
    if let Some(namespace) = netns {
        ip(None, &["link", "set", name, "netns", namespace])?;
    }
    ip(
        netns,
        &["addr", "add", &format!("{address}/32"), "dev", name],
    )?;
    ip(netns, &["link", "set", name, "mtu", mtu, "up"])?;
    ip(netns, &["route", "replace", "default", "dev", name])?;
    Ok(tun)
}
