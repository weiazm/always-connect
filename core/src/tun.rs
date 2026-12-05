//! OS tunnel descriptors. Packet reads and writes omit the OS link header.

use std::io;
use std::os::fd::RawFd;

#[cfg(target_os = "macos")]
pub mod darwin;
#[cfg(target_os = "linux")]
pub mod linux;

pub trait Tun {
    fn fd(&self) -> RawFd;
    fn read<'a>(&self, buffer: &'a mut [u8]) -> io::Result<&'a mut [u8]>;
    fn write(&self, packet: &[u8]) -> io::Result<()>;
}

fn syscall(result: isize) -> io::Result<usize> {
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result as usize)
    }
}
