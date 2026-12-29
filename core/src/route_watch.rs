//! Waiting for the kernel to say the network changed (DESIGN.md §32.15),
//! instead of asking every few seconds: a routing socket delivers a
//! message for every route, address and interface change. Watchers block
//! on it and wake only when something changed (or on a slow fallback).

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::{Duration, Instant};
#[cfg(any(target_os="macos",target_os="ios"))]
use std::os::fd::IntoRawFd;

pub enum Wake {
    Changed { gateway_routes: bool },
    Timeout,
    Stopped,
}

pub struct RouteWatch {
    socket: OwnedFd,
}

impl RouteWatch {
    pub fn new() -> Option<RouteWatch> {
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        let fd = crate::child_io::raw_socket(libc::PF_ROUTE, libc::SOCK_RAW, libc::AF_UNSPEC).ok()?.into_raw_fd();
        #[cfg(not(any(target_os = "macos", target_os = "ios")))]
        let fd = -1;
        if fd < 0 {
            return None;
        }
        unsafe {
            libc::fcntl(fd, libc::F_SETFL, libc::fcntl(fd, libc::F_GETFL) | libc::O_NONBLOCK);
            libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
        }
        Some(RouteWatch { socket: unsafe { OwnedFd::from_raw_fd(fd) } })
    }

    /// Some(false) when the burst held interface or address news; None when
    /// it held only route changes, which leave the interface set alone.
    fn drain_interfaces(&self) -> Option<bool> {
        let mut buf = [0u8; 2048];
        let mut changed = false;
        loop {
            let n = unsafe { libc::read(self.socket.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                let failed = n < 0 && std::io::Error::last_os_error().kind() != std::io::ErrorKind::WouldBlock;
                return (changed || failed).then_some(false);
            }
            changed |= interface_news(&buf[..n as usize]);
        }
    }

    /// Some(gateway_routes) when anything changed; None when the burst held
    /// only refused requests (§80) or lookups, which changed nothing.
    fn drain(&self) -> Option<bool> {
        let mut buf = [0u8; 2048];
        let mut changed = false;
        let mut gateway_routes = false;
        loop {
            let n = unsafe { libc::read(self.socket.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                let failed = n < 0 && std::io::Error::last_os_error().kind() != std::io::ErrorKind::WouldBlock;
                return (changed || failed).then_some(gateway_routes || failed);
            }
            match message(&buf[..n as usize]) {
                Message::Refused => {}
                Message::Changed { gateway } => { changed = true; gateway_routes |= gateway; }
            }
        }
    }

    /// Blocks until a routing change (then waits `settle` for the burst
    /// that usually follows and drains it), `timeout`, or `stop` readable.
    pub fn wait(&self, timeout: Duration, settle: Duration, stop: Option<RawFd>) -> Wake {
        self.wait_with(timeout, settle, stop, Self::drain)
    }

    /// As `wait`, but only an interface appearing, going or changing state,
    /// or an address coming or going, counts (§94.14): route churn does not.
    pub fn wait_interfaces(&self, timeout: Duration, settle: Duration, stop: Option<RawFd>) -> Wake {
        self.wait_with(timeout, settle, stop, Self::drain_interfaces)
    }

    fn wait_with(&self, timeout: Duration, settle: Duration, stop: Option<RawFd>,
                 drain: fn(&Self) -> Option<bool>) -> Wake {
        let deadline = Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Wake::Timeout;
            }
            let mut fds = [
                libc::pollfd { fd: self.socket.as_raw_fd(), events: libc::POLLIN, revents: 0 },
                libc::pollfd { fd: stop.unwrap_or(-1), events: libc::POLLIN, revents: 0 },
            ];
            let n = unsafe { libc::poll(fds.as_mut_ptr(), 2, left.as_millis().min(i32::MAX as u128) as i32) };
            if n < 0 {
                if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Wake::Timeout;
            }
            if n == 0 {
                return Wake::Timeout;
            }
            if fds[1].revents != 0 {
                return Wake::Stopped;
            }
            if fds[0].revents != 0 {
                std::thread::sleep(settle);
                // A burst of refused requests keeps waiting: answering it
                // with a retry would refuse again and wake us again.
                if let Some(gateway_routes) = drain(self) { return Wake::Changed { gateway_routes }; }
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(not(any(target_os = "macos", target_os = "ios")), allow(dead_code))]
enum Message { Refused, Changed { gateway: bool } }

/// One routing-socket message. The kernel echoes every request to all
/// listeners, failed ones included with `rtm_errno` set.
#[cfg(any(target_os = "macos", target_os = "ios"))]
fn message(msg: &[u8]) -> Message {
    if msg.len() < std::mem::size_of::<libc::rt_msghdr>() ||
        !matches!(msg[3] as i32, libc::RTM_ADD | libc::RTM_CHANGE | libc::RTM_DELETE | libc::RTM_REDIRECT | libc::RTM_GET) {
        // Address and interface news always count.
        return Message::Changed { gateway: false };
    }
    let header = unsafe { std::ptr::read_unaligned(msg.as_ptr().cast::<libc::rt_msghdr>()) };
    // A lookup changes nothing. Our own (physical_path) would wake the
    // watcher that makes it, twice a second for good (§134).
    if header.rtm_errno != 0 || header.rtm_type as i32 == libc::RTM_GET { return Message::Refused; }
    let family = std::mem::size_of::<libc::rt_msghdr>() + 1;
    Message::Changed { gateway: header.rtm_flags & libc::RTF_GATEWAY != 0 &&
        header.rtm_addrs & libc::RTA_DST != 0 && msg.get(family).is_none_or(|f| *f == libc::AF_INET as u8) }
}
#[cfg(not(any(target_os = "macos", target_os = "ios")))]
fn message(_: &[u8]) -> Message { Message::Changed { gateway: true } }

/// An interface or address message (not a route): what a VM's shared
/// network starting or stopping produces.
#[cfg(any(target_os = "macos", target_os = "ios"))]
fn interface_news(msg: &[u8]) -> bool {
    msg.len() >= 4 && matches!(msg[3] as i32,
        libc::RTM_IFINFO | libc::RTM_IFINFO2 | libc::RTM_NEWADDR | libc::RTM_DELADDR)
}
#[cfg(not(any(target_os = "macos", target_os = "ios")))]
fn interface_news(_: &[u8]) -> bool { true }

#[cfg(all(test, any(target_os = "macos", target_os = "ios")))]
mod tests {
    use super::*;
    fn route_message(kind: i32, errno: i32, flags: i32) -> Vec<u8> {
        let mut header: libc::rt_msghdr = unsafe { std::mem::zeroed() };
        header.rtm_msglen = (std::mem::size_of::<libc::rt_msghdr>() + 16) as u16;
        header.rtm_version = libc::RTM_VERSION as u8;
        header.rtm_type = kind as u8;
        header.rtm_errno = errno;
        header.rtm_flags = flags;
        header.rtm_addrs = libc::RTA_DST;
        let mut bytes = unsafe { std::slice::from_raw_parts((&header as *const libc::rt_msghdr).cast::<u8>(), std::mem::size_of::<libc::rt_msghdr>()) }.to_vec();
        bytes.extend_from_slice(&[16, libc::AF_INET as u8, 0, 0, 203, 0, 113, 9, 0, 0, 0, 0, 0, 0, 0, 0]);
        bytes
    }

    #[test]
    fn refused_requests_are_not_changes() {
        let gateway = libc::RTF_GATEWAY | libc::RTF_STATIC | libc::RTF_HOST;
        assert_eq!(message(&route_message(libc::RTM_ADD, libc::EEXIST, gateway)), Message::Refused);
        assert_eq!(message(&route_message(libc::RTM_CHANGE, libc::ESRCH, gateway)), Message::Refused);
        assert_eq!(message(&route_message(libc::RTM_ADD, 0, gateway | libc::RTF_DONE)), Message::Changed { gateway: true });
        assert_eq!(message(&route_message(libc::RTM_DELETE, 0, libc::RTF_HOST)), Message::Changed { gateway: false });
        // Somebody looked a route up.
        assert_eq!(message(&route_message(libc::RTM_GET, 0, gateway | libc::RTF_DONE)), Message::Refused);
        // Address and interface news always count.
        assert_eq!(message(&route_message(libc::RTM_NEWADDR, 0, 0)), Message::Changed { gateway: false });
    }

    #[test]
    fn only_interface_and_address_news_wake_the_interface_watch() {
        for kind in [libc::RTM_IFINFO, libc::RTM_IFINFO2, libc::RTM_NEWADDR, libc::RTM_DELADDR] {
            assert!(interface_news(&route_message(kind, 0, 0)), "{kind}");
        }
        for kind in [libc::RTM_ADD, libc::RTM_CHANGE, libc::RTM_DELETE, libc::RTM_GET] {
            assert!(!interface_news(&route_message(kind, 0, libc::RTF_HOST)), "{kind}");
        }
        assert!(!interface_news(&[0, 0]));
    }
}
