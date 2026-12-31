use super::{syscall, Tun};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};

/// A utun with the four-byte address family prefix macOS uses.
pub struct Utun {
    fd: OwnedFd,
    name: String,
}

impl Utun {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn configure_ipv4(
        &self,
        local: std::net::Ipv4Addr,
        peer: std::net::Ipv4Addr,
        mtu: u16,
    ) -> io::Result<()> {
        let status = crate::child_io::status(std::process::Command::new(crate::child_io::system_tool("/sbin/ifconfig")).args([
            self.name(),
            "inet",
            &local.to_string(),
            &peer.to_string(),
            "netmask",
            "255.255.255.255",
            "mtu",
            &mtu.to_string(),
            "up",
        ]))?;
        if status.success() {
            Ok(())
        } else {
            Err(io::Error::other(format!("configure utun: {status}")))
        }
    }
}

impl Tun for Utun {
    fn fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    fn has_nonblocking_reads(&self) -> bool { true }

    fn read<'a>(&self, buffer: &'a mut [u8]) -> io::Result<&'a mut [u8]> {
        // Drain queued packets without a readiness syscall per packet.
        // Keep writes blocking by setting the flag only on recv.
        let length = syscall(unsafe {
            libc::recv(
                self.fd(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                libc::MSG_DONTWAIT,
            )
        })?;
        Ok(buffer.get_mut(4..length).unwrap_or_default())
    }

    fn write(&self, packet: &[u8]) -> io::Result<()> {
        let family = if packet.first().map(|b| b >> 4) == Some(6) {
            libc::AF_INET6
        } else {
            libc::AF_INET
        } as u32;
        let family = family.to_be_bytes();
        let slices = [
            libc::iovec {
                iov_base: family.as_ptr().cast_mut().cast(),
                iov_len: family.len(),
            },
            libc::iovec {
                iov_base: packet.as_ptr().cast_mut().cast(),
                iov_len: packet.len(),
            },
        ];
        syscall(unsafe { libc::writev(self.fd(), slices.as_ptr(), 2) }).map(|_| ())
    }
}

pub fn open() -> io::Result<Utun> {
    let fd =
        crate::child_io::raw_socket(libc::PF_SYSTEM, libc::SOCK_DGRAM, libc::SYSPROTO_CONTROL)?;
    unsafe {
        let mut info: libc::ctl_info = std::mem::zeroed();
        for (slot, byte) in info.ctl_name.iter_mut().zip(b"com.apple.net.utun_control") {
            *slot = *byte as libc::c_char;
        }
        if libc::ioctl(fd.as_raw_fd(), libc::CTLIOCGINFO, &mut info) < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut address: libc::sockaddr_ctl = std::mem::zeroed();
        address.sc_len = std::mem::size_of::<libc::sockaddr_ctl>() as u8;
        address.sc_family = libc::AF_SYSTEM as u8;
        address.ss_sysaddr = libc::AF_SYS_CONTROL as u16;
        address.sc_id = info.ctl_id;
        if libc::connect(
            fd.as_raw_fd(),
            (&address as *const libc::sockaddr_ctl).cast(),
            address.sc_len.into(),
        ) < 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut name = [0u8; 32];
        let mut length = name.len() as libc::socklen_t;
        if libc::getsockopt(
            fd.as_raw_fd(),
            libc::SYSPROTO_CONTROL,
            libc::UTUN_OPT_IFNAME,
            name.as_mut_ptr().cast(),
            &mut length,
        ) < 0
        {
            return Err(io::Error::last_os_error());
        }
        let name = String::from_utf8_lossy(&name[..length.saturating_sub(1) as usize]).into_owned();
        Ok(Utun { fd, name })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixDatagram;
    use std::time::Duration;

    #[test]
    fn read_drains_one_packet_and_returns_when_empty() {
        let (sender, receiver) = UnixDatagram::pair().unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let tun = Utun {
            fd: receiver.into(),
            name: "test".into(),
        };
        let mut buffer = [0; 32];
        let packet = [0, 0, 0, 2, 0x45, 0, 0, 20];
        sender.send(&packet).unwrap();
        assert_eq!(tun.read(&mut buffer).unwrap(), &packet[4..]);
        assert_eq!(
            tun.read(&mut buffer).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            unsafe { libc::fcntl(tun.fd(), libc::F_GETFL) } & libc::O_NONBLOCK,
            0
        );
    }

    #[test]
    fn write_prefixes_the_address_family() {
        let (receiver, sender) = UnixDatagram::pair().unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let tun = Utun {
            fd: sender.into(),
            name: "test".into(),
        };
        for (version, family) in [(0x45, libc::AF_INET), (0x60, libc::AF_INET6)] {
            let packet = [version, 0, 1, 2];
            let mut frame = [0; 8];
            tun.write(&packet).unwrap();
            assert_eq!(receiver.recv(&mut frame).unwrap(), frame.len());
            assert_eq!(&frame[..4], &(family as u32).to_be_bytes());
            assert_eq!(&frame[4..], &packet);
        }
    }
}
