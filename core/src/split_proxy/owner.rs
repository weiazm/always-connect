//! Which process owns a local socket (macOS libproc). A proxy running on
//! this Mac resolves the proxied name through the same system resolver
//! and connects to our address too; its own connections must not be sent
//! back to it (a loop). Offsets of `struct socket_fdinfo` are from the
//! macOS SDK's <sys/proc_info.h> (arm64 and x86_64 alike) and checked by
//! the tests below against real sockets.

use super::Proto;

#[cfg(target_os = "macos")]
mod imp {
    use super::Proto;

    const PROC_PIDLISTFDS: i32 = 1;
    const PROC_PIDFDSOCKETINFO: i32 = 3;
    const PROX_FDTYPE_SOCKET: u32 = 2;
    const SOCKET_FDINFO_SIZE: usize = 792;
    const SOI_PROTOCOL: usize = 180;
    const SOI_FAMILY: usize = 184;
    const SOI_KIND: usize = 256;
    const INSI_LPORT: usize = 268;
    const TCPSI_STATE: usize = 344;
    const SOCKINFO_IN: i32 = 1;
    const SOCKINFO_TCP: i32 = 2;
    const TSI_S_LISTEN: i32 = 1;

    use libc::{proc_listallpids, proc_pidfdinfo, proc_pidinfo};

    struct Socket { proto: i32, kind: i32, local_port: u16, state: i32 }

    fn int(buffer: &[u8], at: usize) -> i32 { i32::from_ne_bytes(buffer[at..at + 4].try_into().unwrap()) }

    fn sockets(pid: i32) -> Vec<Socket> {
        let mut fds = vec![[0u8; 8]; 256];
        let mut n;
        loop {
            let bytes = (fds.len() * 8) as libc::c_int;
            n = unsafe { proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds.as_mut_ptr().cast(), bytes) };
            if n <= 0 { return Vec::new(); }
            if (n as usize) < fds.len() * 8 || fds.len() >= 65536 { break; }
            fds.resize(fds.len() * 4, [0u8; 8]);
        }
        let mut out = Vec::new();
        let mut info = vec![0u8; SOCKET_FDINFO_SIZE];
        for entry in &fds[..n as usize / 8] {
            let fd = i32::from_ne_bytes(entry[..4].try_into().unwrap());
            let kind = u32::from_ne_bytes(entry[4..].try_into().unwrap());
            if kind != PROX_FDTYPE_SOCKET { continue; }
            let got = unsafe { proc_pidfdinfo(pid, fd, PROC_PIDFDSOCKETINFO, info.as_mut_ptr().cast(), SOCKET_FDINFO_SIZE as libc::c_int) };
            if got as usize != SOCKET_FDINFO_SIZE { continue; }
            let family = int(&info, SOI_FAMILY);
            let kind = int(&info, SOI_KIND);
            if (family != libc::AF_INET && family != libc::AF_INET6) || (kind != SOCKINFO_IN && kind != SOCKINFO_TCP) { continue; }
            out.push(Socket {
                proto: int(&info, SOI_PROTOCOL),
                kind,
                local_port: u16::from_be(int(&info, INSI_LPORT) as u16),
                state: if kind == SOCKINFO_TCP { int(&info, TCPSI_STATE) } else { -1 },
            });
        }
        out
    }

    fn pids() -> Vec<i32> {
        let count = unsafe { proc_listallpids(std::ptr::null_mut(), 0) };
        if count <= 0 { return Vec::new(); }
        let mut pids = vec![0i32; count as usize + 64];
        let n = unsafe { proc_listallpids(pids.as_mut_ptr().cast(), (pids.len() * 4) as libc::c_int) };
        pids.truncate(n.max(0) as usize);
        pids.retain(|p| *p > 0);
        pids
    }

    pub fn owns_listener(pid: i32, port: u16) -> bool {
        sockets(pid).iter().any(|s|
            s.kind == SOCKINFO_TCP && s.state == TSI_S_LISTEN && s.local_port == port)
    }

    pub fn listeners(port: u16) -> Vec<i32> {
        pids().into_iter().filter(|pid| sockets(*pid).iter().any(|s|
            s.kind == SOCKINFO_TCP && s.state == TSI_S_LISTEN && s.local_port == port)).collect()
    }

    pub fn owns(pid: i32, proto: Proto, local_port: u16) -> bool {
        let wanted = if proto == Proto::Tcp { libc::IPPROTO_TCP } else { libc::IPPROTO_UDP };
        sockets(pid).iter().any(|s| s.proto == wanted && s.local_port == local_port && s.state != TSI_S_LISTEN)
    }

    pub fn name(pid: i32) -> String {
        let mut buf = [0u8; 256];
        let n = unsafe { libc::proc_name(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
        if n <= 0 { return String::new(); }
        String::from_utf8_lossy(&buf[..n as usize]).into_owned()
    }

    pub fn owners(wanted: &[(bool, u16)]) -> HashMap<(bool, u16), (i32, String)> {
        let mut out = HashMap::new();
        if wanted.is_empty() { return out; }
        for pid in pids() {
            for s in sockets(pid) {
                if s.state == TSI_S_LISTEN { continue; }
                let key = (s.proto == libc::IPPROTO_TCP, s.local_port);
                if wanted.contains(&key) && !out.contains_key(&key) { out.insert(key, (pid, name(pid))); }
            }
            if out.len() == wanted.len() { break; }
        }
        out
    }

    pub fn pids_named(wanted: &str) -> Vec<i32> {
        pids().into_iter().filter(|pid| name(*pid) == wanted).collect()
    }

    use std::collections::HashMap;
}

#[cfg(not(target_os = "macos"))]
mod imp {
    use super::Proto;
    pub fn listeners(port: u16) -> Vec<i32> {
        #[cfg(target_os = "linux")]
        {
            let target = format!("0100007F:{port:04X}");
            let Ok(text) = std::fs::read_to_string("/proc/net/tcp") else { return Vec::new() };
            let mut inodes = Vec::new();
            for line in text.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 10 && cols[1] == target && cols[3] == "0A" {
                    inodes.push(format!("socket:[{}]", cols[9]));
                }
            }
            if inodes.is_empty() { return Vec::new(); }
            let mut out = Vec::new();
            if let Ok(entries) = std::fs::read_dir("/proc") {
                for entry in entries.flatten() {
                    let Ok(pid) = entry.file_name().to_string_lossy().parse::<i32>() else { continue };
                    if let Ok(fds) = std::fs::read_dir(entry.path().join("fd")) {
                        for fd in fds.flatten() {
                            if let Ok(link) = std::fs::read_link(fd.path()) {
                                if inodes.iter().any(|i| link.to_string_lossy() == *i) {
                                    out.push(pid);
                                    break;
                                }
                            }
                        }
                    }
                }
            }
            return out;
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = port;
            Vec::new()
        }
    }
    pub fn owns_listener(pid: i32, port: u16) -> bool {
        #[cfg(target_os = "linux")]
        {
            let target = format!("0100007F:{port:04X}");
            let Ok(text) = std::fs::read_to_string("/proc/net/tcp") else { return false };
            let mut inodes = Vec::new();
            for line in text.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 10 && cols[1] == target && cols[3] == "0A" {
                    inodes.push(format!("socket:[{}]", cols[9]));
                }
            }
            if inodes.is_empty() { return false; }
            if let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) {
                for fd in fds.flatten() {
                    if let Ok(link) = std::fs::read_link(fd.path()) {
                        if inodes.iter().any(|i| link.to_string_lossy() == *i) {
                            return true;
                        }
                    }
                }
            }
            false
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (pid, port);
            false
        }
    }
    pub fn owns(_pid: i32, _proto: Proto, _local_port: u16) -> bool { false }
    pub fn owners(_wanted: &[(bool, u16)]) -> std::collections::HashMap<(bool, u16), (i32, String)> { Default::default() }
    pub fn pids_named(_wanted: &str) -> Vec<i32> { Vec::new() }
}

/// Processes listening on TCP `port` (a proxy's own port).
pub fn listeners(port: u16) -> Vec<i32> { imp::listeners(port) }

/// Whether `pid` currently owns a listening TCP socket on `port`.
pub fn owns_listener(pid: i32, port: u16) -> bool { imp::owns_listener(pid, port) }

/// Whether `pid` has a (non-listening) socket of `proto` on `local_port`.
pub fn owns(pid: i32, proto: Proto, local_port: u16) -> bool { imp::owns(pid, proto, local_port) }

/// The process (pid, name) holding each wanted (is TCP, local port)
/// socket: one pass over every process (DESIGN §八十八, only on a change).
pub fn owners(wanted: &[(bool, u16)]) -> std::collections::HashMap<(bool, u16), (i32, String)> { imp::owners(wanted) }

/// The processes with this name (mDNSResponder, §八十八).
pub fn pids_named(name: &str) -> Vec<i32> { imp::pids_named(name) }

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream, UdpSocket};

    #[test]
    fn finds_this_process_by_its_sockets() {
        let me = std::process::id() as i32;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        assert!(listeners(port).contains(&me), "a listening TCP socket");
        let client = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let client_port = client.local_addr().unwrap().port();
        assert!(owns(me, Proto::Tcp, client_port), "a connected TCP socket");
        assert!(!owns(me, Proto::Udp, client_port));
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let udp_port = udp.local_addr().unwrap().port();
        assert!(owns(me, Proto::Udp, udp_port), "a UDP socket");
        drop(client);
        drop(udp);
        assert!(!owns(me, Proto::Udp, udp_port));
        assert!(listeners(1).is_empty() || !listeners(1).contains(&me));
    }
}
