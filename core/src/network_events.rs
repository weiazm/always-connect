//! Darwin kernel network notifications. The daemon registers the descriptor
//! on its dispatch queue and uses its existing idle tick to finish log groups.

#[cfg(any(target_os = "macos", test))]
mod events {
    use std::collections::BTreeMap;
    use std::time::{Duration, Instant};

    // sys/kern_event.h, net/net_kev.h, and net/if_var.h in the Darwin SDK.
    pub(super) const VENDOR_APPLE: u32 = 1;
    pub(super) const NETWORK_CLASS: u32 = 1;
    const INET: u32 = 1;
    const DATA_LINK: u32 = 2;
    const HEADER_SIZE: usize = 24;
    const INTERFACE_NAME: std::ops::Range<usize> = 32..48;
    const WINDOW: Duration = Duration::from_secs(10);
    const MAX_GROUPS: usize = 64;

    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    struct Event {
        kind: &'static str,
        interface: String,
    }

    fn field(bytes: &[u8], at: usize) -> Option<u32> {
        Some(u32::from_ne_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
    }

    fn parse(bytes: &[u8]) -> Option<Event> {
        let length = field(bytes, 0)? as usize;
        let bytes = bytes.get(..length)?;
        if field(bytes, 4)? != VENDOR_APPLE || field(bytes, 8)? != NETWORK_CLASS {
            return None;
        }
        let kind = match (field(bytes, 12)?, field(bytes, 20)?) {
            (INET, 1) if length >= 76 => "addr-added",
            (INET, 2) if length >= 76 => "addr-changed",
            (INET, 3) if length >= 76 => "addr-deleted",
            (INET, 7) if length >= 53 => "address-conflict",
            (INET, 9) => "router-arp-failure",
            (DATA_LINK, 9) => "interface-added",
            (DATA_LINK, 11) => "interface-deleted",
            (DATA_LINK, 12) => "link-down",
            (DATA_LINK, 13) => "link-up",
            _ => return None,
        };
        let unit = field(bytes, HEADER_SIZE + 4)?;
        let name = bytes.get(INTERFACE_NAME)?;
        let name = name.get(..name.iter().position(|byte| *byte == 0)?)?;
        if name.is_empty() || !name.iter().all(u8::is_ascii_alphanumeric) {
            return None;
        }
        let name = std::str::from_utf8(name).ok()?;
        if matches!(kind, "link-down" | "link-up") && !name.starts_with("en") {
            return None;
        }
        Some(Event { kind, interface: format!("{name}{unit}") })
    }

    #[derive(Default)]
    pub(super) struct Groups {
        pending: BTreeMap<Event, (Instant, u64)>,
        overflow: u64,
    }

    impl Groups {
        pub(super) fn add(&mut self, data: &[u8], now: Instant, emit: &mut impl FnMut(String)) {
            let Some(event) = parse(data) else { return };
            #[cfg(target_os = "macos")]
            {
                use crate::network_snapshot::{request, Reason};
                let reason = match event.kind {
                    "router-arp-failure" => Some(Reason::RouterArpFailure),
                    "address-conflict" => Some(Reason::AddressConflict),
                    "addr-deleted" if crate::split_proxy::tunnel::active_name().as_deref() != Some(&event.interface)
                        && !crate::network_guard::shared().and_then(|guard| guard.held_snapshot())
                            .is_some_and(|(_, inputs)| inputs.tunnel_if == event.interface) => Some(Reason::AddressDeleted),
                    _ => None,
                };
                if let Some(reason) = reason { request(reason); }
            }
            if let Some((start, count)) = self.pending.get_mut(&event) {
                if now.duration_since(*start) < WINDOW {
                    *count = count.saturating_add(1);
                } else {
                    emit(line(&event, *count));
                    (*start, *count) = (now, 1);
                }
            } else if self.pending.len() < MAX_GROUPS {
                self.pending.insert(event, (now, 1));
            } else {
                self.overflow = self.overflow.saturating_add(1);
            }
        }

        pub(super) fn flush(&mut self, now: Instant, all: bool, mut emit: impl FnMut(String)) {
            self.pending.retain(|event, (start, count)| {
                if !all && now.duration_since(*start) < WINDOW {
                    return true;
                }
                emit(line(event, *count));
                false
            });
            if self.overflow > 0 {
                emit(format!("[net] groups-overflow count={}", std::mem::take(&mut self.overflow)));
            }
        }
    }

    fn line(event: &Event, count: u64) -> String {
        format!("[net] {} if={} count={count}", event.kind, event.interface)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn message(class: u32, code: u32, name: &[u8], unit: u32) -> [u8; 76] {
            let mut bytes = [0; 76];
            for (offset, word) in [
                (0, 76u32), (4, 1), (8, 1), (12, class), (20, code), (28, unit),
            ] {
                bytes[offset..offset + 4].copy_from_slice(&word.to_ne_bytes());
            }
            bytes[32..32 + name.len()].copy_from_slice(name);
            bytes
        }

        #[test]
        fn reads_interface_and_kind_from_darwin_messages() {
            for (class, code, kind) in [
                (1, 1, "addr-added"), (1, 2, "addr-changed"), (1, 3, "addr-deleted"),
                (1, 7, "address-conflict"), (1, 9, "router-arp-failure"),
                (2, 9, "interface-added"), (2, 11, "interface-deleted"),
                (2, 12, "link-down"), (2, 13, "link-up"),
            ] {
                assert_eq!(parse(&message(class, code, b"en", 12)),
                    Some(Event { kind, interface: "en12".into() }));
            }
            let bytes = message(1, 9, b"utun", 7);
            assert!(parse(&bytes[..48]).is_none());
            let mut short_arp = bytes[..48].to_vec();
            short_arp[..4].copy_from_slice(&48u32.to_ne_bytes());
            assert_eq!(parse(&short_arp).unwrap().interface, "utun7");
            assert!(parse(&message(2, 12, b"utun", 7)).is_none());
            assert!(parse(&message(1, 9, b"en\n", 0)).is_none());
            assert!(parse(&message(6, 3, b"en", 0)).is_none());
        }

        #[test]
        fn coalesces_per_kind_and_interface_and_bounds_pending_groups() {
            let mut groups = Groups::default();
            let mut output = Vec::new();
            let start = Instant::now();
            let arp = message(1, 9, b"en", 0);
            groups.add(&arp, start, &mut |line| output.push(line));
            groups.add(&arp, start + WINDOW / 2, &mut |line| output.push(line));
            groups.add(&arp, start + WINDOW, &mut |line| output.push(line));
            assert_eq!(output, ["[net] router-arp-failure if=en0 count=2"]);
            for unit in 0..MAX_GROUPS as u32 {
                groups.add(&message(2, 12, b"en", unit), start + WINDOW, &mut |_| {});
            }
            groups.flush(start + WINDOW, false, |line| output.push(line));
            assert_eq!(output[1], "[net] groups-overflow count=1");
            groups.flush(start + WINDOW, true, |line| output.push(line));
            assert_eq!(output.len(), MAX_GROUPS + 2);
            assert!(output.contains(&"[net] router-arp-failure if=en0 count=1".into()));
        }
    }
}

#[cfg(target_os = "macos")]
mod darwin {
    use super::events::{Groups, NETWORK_CLASS, VENDOR_APPLE};
    use std::io;
    use std::os::fd::{AsRawFd, IntoRawFd};
    use std::sync::{Mutex, OnceLock};
    use std::time::Instant;

    fn groups() -> &'static Mutex<Groups> {
        static GROUPS: OnceLock<Mutex<Groups>> = OnceLock::new();
        GROUPS.get_or_init(Mutex::default)
    }

    fn open() -> io::Result<i32> {
        // _IOW('e', 2, struct kev_request), sys/kern_event.h.
        const SIOCSKEVFILT: libc::c_ulong = 0x800c6502;
        let socket = crate::child_io::raw_socket(libc::PF_SYSTEM, libc::SOCK_RAW, libc::SYSPROTO_EVENT)?;
        let filter = [VENDOR_APPLE, NETWORK_CLASS, 0u32];
        if unsafe { libc::ioctl(socket.as_raw_fd(), SIOCSKEVFILT, filter.as_ptr()) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(socket.into_raw_fd())
    }

    #[no_mangle]
    pub extern "C" fn ac_network_events_open() -> i32 {
        open().unwrap_or_else(|error| {
            crate::network_guard::log(&format!("[net] listener-unavailable errno={}", error.raw_os_error().unwrap_or(0)));
            -1
        })
    }

    #[no_mangle]
    pub extern "C" fn ac_network_events_read(fd: i32) -> i32 {
        let mut bytes = [0u8; 2048];
        // Yield to other work if a continuous event burst keeps the socket ready.
        for _ in 0..64 {
            let size = unsafe { libc::recv(fd, bytes.as_mut_ptr().cast(), bytes.len(), libc::MSG_DONTWAIT) };
            if size > 0 {
                groups().lock().unwrap().add(&bytes[..size as usize], Instant::now(),
                    &mut |line| crate::network_guard::log(&line));
                continue;
            }
            let error = io::Error::last_os_error();
            if size < 0 && error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if size < 0 && error.kind() == io::ErrorKind::WouldBlock {
                return 0;
            }
            crate::network_guard::log(&format!("[net] listener-ended errno={}", error.raw_os_error().unwrap_or(0)));
            return -1;
        }
        0
    }

    #[no_mangle]
    pub extern "C" fn ac_network_events_flush(all: u32) {
        groups().lock().unwrap().flush(Instant::now(), all != 0, |line| crate::network_guard::log(&line));
    }
}
