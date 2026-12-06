//! IPv4 packets and TCP address translation for the proxy tunnel.

use super::relay::MAX_CONNECTIONS;
use crate::reroute::{checksum as wire_checksum, ip_header};
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant};

const IP_HEADER: usize = 20;
const TCP_HEADER: usize = 20;
const UDP_HEADER: usize = 8;
const ICMP_HEADER: usize = 8;
const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;
const TCP_ACK: u8 = 0x10;

const FIRST_PORT: u16 = 49152;
const TCP_IDLE: Duration = Duration::from_secs(2 * 60 * 60);
const TCP_CLOSING: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct Flow {
    pub source: SocketAddrV4,
    pub destination: SocketAddrV4,
}

#[derive(Clone, Copy)]
enum Transport {
    Tcp(u8),
    Udp,
}

pub(super) struct Packet<'a> {
    bytes: &'a mut [u8],
    transport: Transport,
}

fn word(bytes: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes([bytes[offset], bytes[offset + 1]])
}

impl<'a> Packet<'a> {
    pub(super) fn parse(bytes: &'a mut [u8]) -> Option<Self> {
        // Reject IP options and fragments. DF is the only accepted flag.
        if bytes.len() < IP_HEADER
            || bytes[0] != 0x45
            || usize::from(word(bytes, 2)) != bytes.len()
            || word(bytes, 6) & !0x4000 != 0
        {
            return None;
        }
        let segment = &bytes[IP_HEADER..];
        let transport = match bytes[9] {
            6 if segment.len() >= TCP_HEADER => {
                // TCP options (e.g. MSS) are part of normal handshakes and
                // stay byte-for-byte intact when the endpoints are changed.
                let header = usize::from(segment[12] >> 4) * 4;
                if !(TCP_HEADER..=segment.len()).contains(&header)
                    || word(segment, 0) == 0
                    || word(segment, 2) == 0
                {
                    return None;
                }
                Transport::Tcp(segment[13])
            }
            17 if segment.len() >= UDP_HEADER && usize::from(word(segment, 4)) == segment.len() => {
                Transport::Udp
            }
            _ => return None,
        };
        Some(Self { bytes, transport })
    }

    pub(super) fn bytes(&self) -> &[u8] {
        self.bytes
    }

    pub(super) fn flow(&self) -> Flow {
        let address = |offset| {
            Ipv4Addr::new(
                self.bytes[offset],
                self.bytes[offset + 1],
                self.bytes[offset + 2],
                self.bytes[offset + 3],
            )
        };
        Flow {
            source: SocketAddrV4::new(address(12), word(self.bytes, IP_HEADER)),
            destination: SocketAddrV4::new(address(16), word(self.bytes, IP_HEADER + 2)),
        }
    }

    pub(super) fn udp_payload(&self) -> Option<&[u8]> {
        matches!(self.transport, Transport::Udp).then(|| &self.bytes[IP_HEADER + UDP_HEADER..])
    }

    pub(super) fn udp_unreachable(&self) -> [u8; IP_HEADER * 2 + UDP_HEADER + ICMP_HEADER] {
        let flow = self.flow();
        let mut message = [0; IP_HEADER * 2 + UDP_HEADER + ICMP_HEADER];
        let header = ip_header(
            *flow.destination.ip(),
            *flow.source.ip(),
            1,
            message.len() as u16,
            false,
        );
        message[..IP_HEADER].copy_from_slice(&header);
        let icmp = &mut message[IP_HEADER..];
        icmp[..2].copy_from_slice(&[3, 3]); // Destination unreachable / port unreachable.
        icmp[ICMP_HEADER..].copy_from_slice(&self.bytes[..IP_HEADER + UDP_HEADER]);
        let sum = wire_checksum(&[icmp]);
        icmp[2..4].copy_from_slice(&sum.to_be_bytes());
        message
    }

    fn rewrite_tcp(&mut self, flow: Flow) {
        let (ip, tcp) = self.bytes.split_at_mut(IP_HEADER);
        let mut addresses = [0; 8];
        addresses[..4].copy_from_slice(&flow.source.ip().octets());
        addresses[4..].copy_from_slice(&flow.destination.ip().octets());
        let mut ports = [0; 4];
        ports[..2].copy_from_slice(&flow.source.port().to_be_bytes());
        ports[2..].copy_from_slice(&flow.destination.port().to_be_bytes());

        // IPv4 and the TCP pseudo-header use the same address words.
        let address_delta = replace_words(0, &ip[12..20], &addresses);
        let ip_sum = u32::from(!word(ip, 10)) + address_delta;
        let tcp_sum = replace_words(u32::from(!word(tcp, 16)) + address_delta, &tcp[..4], &ports);
        ip[10..12].copy_from_slice(&checksum(ip_sum).to_be_bytes());
        tcp[16..18].copy_from_slice(&checksum(tcp_sum).to_be_bytes());
        ip[12..20].copy_from_slice(&addresses);
        tcp[..4].copy_from_slice(&ports);
    }
}

pub(super) fn udp_reply(flow: Flow, payload: &[u8], buffer: &mut Vec<u8>) -> bool {
    let Ok(total) = u16::try_from(IP_HEADER + UDP_HEADER + payload.len()) else {
        return false;
    };
    let udp_length = total - IP_HEADER as u16;
    let ip = ip_header(*flow.destination.ip(), *flow.source.ip(), 17, total, false);
    let mut udp = [0; UDP_HEADER];
    udp[..2].copy_from_slice(&flow.destination.port().to_be_bytes());
    udp[2..4].copy_from_slice(&flow.source.port().to_be_bytes());
    udp[4..6].copy_from_slice(&udp_length.to_be_bytes());
    let [length_hi, length_lo] = udp_length.to_be_bytes();
    let sum = wire_checksum(&[&ip[12..20], &[0, 17, length_hi, length_lo], &udp, payload]);
    udp[6..8].copy_from_slice(&(if sum == 0 { u16::MAX } else { sum }).to_be_bytes());
    buffer.clear();
    buffer.extend_from_slice(&ip);
    buffer.extend_from_slice(&udp);
    buffer.extend_from_slice(payload);
    true
}

// RFC 1624 Eq. 3: add the complement of each old word and the new word
// before folding and complementing. Preserve a result of +0 (0x0000).
fn replace_words(mut sum: u32, before: &[u8], after: &[u8]) -> u32 {
    for offset in (0..before.len()).step_by(2) {
        sum += u32::from(!word(before, offset)) + u32::from(word(after, offset));
    }
    sum
}

fn checksum(mut sum: u32) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

struct Mapping {
    original: Flow,
    last_seen: Instant,
    closing_since: Option<Instant>,
    app_fin: bool,
    listener_fin: bool,
}

impl Mapping {
    fn observe(&mut self, flags: u8, from_listener: bool, now: Instant) {
        self.last_seen = now;
        if flags & TCP_FIN != 0 {
            if from_listener {
                self.listener_fin = true;
            } else {
                self.app_fin = true;
            }
        }
        // A single FIN is a half-close. The other side can still send data.
        if flags & TCP_RST != 0 || self.app_fin && self.listener_fin {
            self.closing_since.get_or_insert(now);
        }
    }

    fn expired(&self, now: Instant) -> bool {
        match self.closing_since {
            Some(since) => now.duration_since(since) >= TCP_CLOSING,
            None => now.duration_since(self.last_seen) >= TCP_IDLE,
        }
    }
}

pub(super) struct TcpRewrite {
    listener: SocketAddrV4,
    peer_ip: Ipv4Addr,
    ports: HashMap<Flow, u16>,
    mappings: HashMap<u16, Mapping>,
    next_port: u16,
}

impl TcpRewrite {
    pub(super) fn new(listener: SocketAddrV4, peer_ip: Ipv4Addr) -> Self {
        Self {
            listener,
            peer_ip,
            ports: HashMap::new(),
            mappings: HashMap::new(),
            next_port: FIRST_PORT,
        }
    }

    /// The addresses the application used, from the listener's accepted peer.
    pub(super) fn original(&self, peer: SocketAddrV4, now: Instant) -> Option<Flow> {
        if *peer.ip() != self.peer_ip {
            return None;
        }
        self.mappings
            .get(&peer.port())
            .filter(|mapping| !mapping.expired(now))
            .map(|mapping| mapping.original)
    }

    /// Rewrite in place. A false result leaves the input unchanged.
    pub(super) fn rewrite(&mut self, packet: &mut Packet<'_>, now: Instant) -> bool {
        let Transport::Tcp(flags) = packet.transport else {
            return false;
        };
        let flow = packet.flow();
        let from_listener = *flow.destination.ip() == self.peer_ip;
        let translated = if from_listener {
            if flow.source != self.listener {
                return false;
            }
            let Some(mapping) = self.mappings.get_mut(&flow.destination.port()) else {
                return false;
            };
            if mapping.expired(now) {
                return false;
            }
            mapping.observe(flags, true, now);
            Flow {
                source: mapping.original.destination,
                destination: mapping.original.source,
            }
        } else {
            if *flow.source.ip() == self.peer_ip || flow.destination.ip() == self.listener.ip() {
                return false;
            }
            let Some(port) = self.application_port(flow, flags, now) else {
                return false;
            };
            Flow {
                source: SocketAddrV4::new(self.peer_ip, port),
                destination: self.listener,
            }
        };
        packet.rewrite_tcp(translated);
        true
    }

    fn application_port(&mut self, flow: Flow, flags: u8, now: Instant) -> Option<u16> {
        if let Some(&port) = self.ports.get(&flow) {
            let mapping = self.mappings.get_mut(&port).expect("allocated application port");
            if !mapping.expired(now) {
                mapping.observe(flags, false, now);
                return Some(port);
            }
            self.mappings.remove(&port);
            self.ports.remove(&flow);
        }
        if flags & (TCP_SYN | TCP_ACK | TCP_FIN | TCP_RST) != TCP_SYN {
            return None;
        }
        if self.mappings.len() == MAX_CONNECTIONS {
            self.mappings.retain(|_, mapping| {
                if mapping.expired(now) {
                    self.ports.remove(&mapping.original);
                    return false;
                }
                true
            });
            if self.mappings.len() == MAX_CONNECTIONS {
                return None;
            }
        }
        loop {
            let port = self.next_port;
            self.next_port = port.checked_add(1).unwrap_or(FIRST_PORT);
            if let std::collections::hash_map::Entry::Vacant(slot) = self.mappings.entry(port) {
                slot.insert(Mapping {
                    original: flow,
                    last_seen: now,
                    closing_since: None,
                    app_fin: false,
                    listener_fin: false,
                });
                self.ports.insert(flow, port);
                return Some(port);
            }
        }
    }
}

#[cfg(test)]
mod tests;
