//! The domain split's DNS forwarder (DESIGN.md §26.4, §26.13, §28.3;
//! moved from Swift to Rust in §32.6).
//!
//! The system resolver uses only this forwarder in split mode (§48).
//! Direct names use physical-interface DNS; other names use the current
//! VPN interface's DNS, over UDP then TCP. Unavailable/invalid bindings
//! fail closed. Validated address observations commit through the engine
//! queue before an answer is returned; stale generations are discarded.
//!
//! The tunnel carries IPv4 only and pf drops IPv6 out of the Mac in
//! split mode, so AAAA answers are empty for every name. HTTPS and SVCB
//! answers pass with their address hints taken out (§42), so a client
//! connects only to what an A query returned, which is routed first.
//!
//! Threads: one waits (poll, no timeout) on the UDP and TCP sockets and
//! drains whatever is ready; queries are answered by pooled workers with
//! a small stack, at most `MAX_INFLIGHT` at a time (more are dropped: the
//! client retries), which leave after 30 s without work. Idle, the
//! forwarder is one parked thread and wakes for nothing.

use regex_lite::Regex;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use crate::rule_dns::{exchange_endpoint, Endpoint, FallbackTarget, QueryError, RouteHealth};

pub const TYPE_A: u16 = 1;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_SVCB: u16 = 64;
pub const TYPE_HTTPS: u16 = 65;
const TYPE_NS: u16 = 2;
const TYPE_CNAME: u16 = 5;
const TYPE_SOA: u16 = 6;
const TYPE_PTR: u16 = 12;
const TYPE_MX: u16 = 15;
const TYPE_SRV: u16 = 33;
const TYPE_DNAME: u16 = 39;
/// SvcParamKeys (RFC 9460 §14.3.2).
const SVC_MANDATORY: u16 = 0;
const SVC_IPV4HINT: u16 = 4;
const SVC_IPV6HINT: u16 = 6;

const MAX_INFLIGHT: usize = 64;
/// Upstream exchanges per path (direct/local DNS vs company DNS). A dead or
/// blocked upstream on one path cannot take every worker slot (§61.6).
const PATH_INFLIGHT: usize = 48;
const WORKER_STACK: usize = 128 * 1024;
/// How long a worker waits for the next query before it leaves.
const WORKER_IDLE: Duration = Duration::from_secs(30);
/// Recently answered addresses kept for the connections page (§28.7).
const NAME_CACHE_LIMIT: usize = 4096;

// MARK: - Wire format (RFC 1035), just enough for the forwarder

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    pub name: String,
    pub qtype: u16,
}

/// (name, offset after the name in its own position), following
/// compression pointers with a hop limit.
pub fn read_name(m: &[u8], start: usize) -> Option<(String, usize)> {
    let mut name=String::with_capacity(64); let mut at=start; let mut end=None; let mut hops=0; let mut size=1;
    while at<m.len() {
        let len=m[at] as usize;
        if len==0 {return Some((name,end.unwrap_or(at+1)));}
        if len & 0xc0 == 0xc0 {
            if at+1>=m.len() || hops>=16 {return None;}
            end.get_or_insert(at+2); at=((len&0x3f)<<8)|m[at+1] as usize; hops+=1; continue;
        }
        if len & 0xc0 != 0 || at+1+len>m.len() {return None;}
        size+=1+len; if size>255 {return None;}
        if !name.is_empty(){name.push('.');}
        name.push_str(&String::from_utf8_lossy(&m[at+1..at+1+len])); at+=1+len;
    }
    None
}

/// Allocation-free common question shape; compressed/opaque names use the
/// full decoder. The accepted characters match the strict address decoder.
fn plain_name_end(m: &[u8], start: usize) -> Option<usize> {
    let mut at=start;
    loop {
        let len=*m.get(at)? as usize;
        if len==0 {return Some(at+1);}
        if len>63 || at+len+2-start>255 {return None;}
        if !m.get(at+1..at+1+len)?.iter().all(|c|c.is_ascii_alphanumeric()||*c==b'-'||*c==b'_') {return None;}
        at+=1+len;
    }
}

pub fn question(m: &[u8]) -> Option<Question> {
    if m.len() < 12 || ((m[4] as usize) << 8 | m[5] as usize) < 1 {
        return None;
    }
    let (name, end) = read_name(m, 12)?;
    if end + 4 > m.len() {
        return None;
    }
    Some(Question { name, qtype: (m[end] as u16) << 8 | m[end + 1] as u16 })
}

pub fn is_truncated(m: &[u8]) -> bool {
    m.len() >= 3 && m[2] & 0x02 != 0
}

/// Minimum spacing of system DNS refreshes after lookups recover (§94.7).
const RECOVERY_FLUSH_INTERVAL: Duration = Duration::from_secs(30);

/// Upstream DNS path for recovery tracking (§94.11). Tracking per path avoids
/// a healthy direct lookup clearing a tunnel or proxy DNS failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum RecoveryPath {
    Local = 1 << 0,
    Tunnel = 1 << 1,
    Proxy = 1 << 2,
}

/// Tracks upstream A-record failures per route so the first valid answer on
/// that route refreshes the system DNS cache once (§94.7, §94.11).
#[derive(Default)]
struct RecoveryFlush {
    failed: u8,
    last: Option<Instant>,
}

impl RecoveryFlush {
    fn on_outcome(&mut self, path: RecoveryPath, succeeded: bool, now: Instant) -> bool {
        let bit = path as u8;
        if !succeeded {
            self.failed |= bit;
            return false;
        }
        if self.failed & bit == 0
            || self.last.is_some_and(|at| now.duration_since(at) < RECOVERY_FLUSH_INTERVAL)
        {
            return false;
        }
        self.failed &= !bit;
        self.last = Some(now);
        true
    }
}

fn answer_succeeded(answer: Option<&[u8]>) -> bool {
    answer.is_some_and(|reply| reply.len() >= 4 && matches!(reply[3] & 0x0f, 0 | 3))
}

/// The query turned into a NOERROR answer with no records.
pub fn empty_answer(query: &[u8]) -> Option<Vec<u8>> {
    let (_, end) = read_name(query, 12)?;
    if end + 4 > query.len() {
        return None;
    }
    let mut out = query[..end + 4].to_vec();
    out[2] = 0x80 | (query[2] & 0x01); // QR, keep RD
    out[3] = 0x80; // RA, NOERROR
    out[4] = 0;
    out[5] = 1; // one question
    for b in &mut out[6..12] {
        *b = 0; // no answer/authority/additional records
    }
    Some(out)
}

/// Every A record in the answer section (CNAME chains included).
pub fn ipv4_answers(m: &[u8]) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    if m.len() < 12 {
        return out;
    }
    let qd = (m[4] as usize) << 8 | m[5] as usize;
    let an = (m[6] as usize) << 8 | m[7] as usize;
    let mut at = 12;
    for _ in 0..qd {
        match read_name(m, at) {
            Some((_, end)) => at = end + 4,
            None => return out,
        }
    }
    for _ in 0..an {
        let Some((_, end)) = read_name(m, at) else { break };
        if end + 10 > m.len() {
            break;
        }
        let rtype = (m[end] as u16) << 8 | m[end + 1] as u16;
        let length = (m[end + 8] as usize) << 8 | m[end + 9] as usize;
        let data = end + 10;
        if data + length > m.len() {
            break;
        }
        if rtype == TYPE_A && length == 4 {
            out.push(Ipv4Addr::new(m[data], m[data + 1], m[data + 2], m[data + 3]));
        }
        at = data + length;
    }
    out
}

// MARK: - HTTPS/SVCB answers without addresses (§42)

/// A name as raw labels (compression pointers followed, with a hop
/// limit; 255 bytes at most) and the offset after it in its own place.
fn read_labels(m: &[u8], start: usize) -> Option<(Vec<Vec<u8>>, usize)> {
    let mut labels = Vec::new();
    let mut at = start;
    let mut end = None;
    let mut hops = 0;
    let mut size = 1;
    loop {
        let len = *m.get(at)? as usize;
        if len == 0 {
            return Some((labels, end.unwrap_or(at + 1)));
        }
        if len & 0xC0 == 0xC0 {
            let low = *m.get(at + 1)? as usize;
            if hops >= 16 {
                return None;
            }
            end.get_or_insert(at + 2);
            at = (len & 0x3F) << 8 | low;
            hops += 1;
            continue;
        }
        if len & 0xC0 != 0 {
            return None; // extended label types (RFC 6891 obsoleted them)
        }
        let label = m.get(at + 1..at + 1 + len)?;
        size += 1 + len;
        if size > 255 {
            return None;
        }
        labels.push(label.to_vec());
        at += 1 + len;
    }
}

fn is_service(qtype: u16) -> bool {
    qtype == TYPE_HTTPS || qtype == TYPE_SVCB
}

fn same_name(a: &[Vec<u8>], b: &[Vec<u8>]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.eq_ignore_ascii_case(y))
}

type Labels = Vec<Vec<u8>>;

/// A record as it is written back: owner, type/class/TTL, data.
type Record = (Labels, [u8; 8], Vec<Part>);

/// An SVCB record's data: SvcPriority, TargetName, SvcParams, and
/// whether anything was taken out.
type Svcb = (Vec<u8>, Labels, Vec<u8>, bool);

/// A piece of record data as it is written back.
enum Part {
    Bytes(Vec<u8>),
    /// A name that may be compressed (RFC 1035 types).
    Name(Vec<Vec<u8>>),
    /// A name that must not be (SRV, DNAME, SVCB's TargetName).
    Plain(Vec<Vec<u8>>),
}

enum Shape {
    Name(bool),
    Fixed(usize),
}

/// Record data laid out as `shape`, which must cover it exactly.
fn parts(m: &[u8], data: usize, stop: usize, shape: &[Shape]) -> Option<Vec<Part>> {
    let mut at = data;
    let mut out = Vec::new();
    for s in shape {
        match s {
            Shape::Name(compressible) => {
                let (name, end) = read_labels(m, at)?;
                at = end;
                out.push(if *compressible { Part::Name(name) } else { Part::Plain(name) });
            }
            Shape::Fixed(k) => {
                out.push(Part::Bytes(m.get(at..at + k)?.to_vec()));
                at += k;
            }
        }
    }
    (at == stop).then_some(out)
}

/// An SVCB/HTTPS record's data (RFC 9460 §2.2) with ipv4hint and
/// ipv6hint taken out (and out of "mandatory", which may list them).
fn svcb_without_hints(m: &[u8], data: usize, stop: usize, strip_ech: bool) -> Option<Svcb> {
    let priority = m.get(data..data + 2)?.to_vec();
    let (target, mut at) = read_labels(m, data + 2)?;
    let mut params = Vec::new();
    let mut removed = false;
    let omit = |key| key == SVC_IPV4HINT || key == SVC_IPV6HINT || (strip_ech && key == 5);
    while at < stop {
        let head = m.get(at..at + 4)?;
        let key = (head[0] as u16) << 8 | head[1] as u16;
        let len = (head[2] as usize) << 8 | head[3] as usize;
        let value = m.get(at + 4..at + 4 + len)?;
        at += 4 + len;
        if omit(key) {
            removed = true;
            continue;
        }
        let mut value = value.to_vec();
        if key == SVC_MANDATORY {
            if value.len() % 2 != 0 {
                return None;
            }
            let keys: Vec<u8> = value
                .chunks(2)
                .filter(|k| {
                    let k = (k[0] as u16) << 8 | k[1] as u16;
                    !omit(k)
                })
                .flatten()
                .copied()
                .collect();
            if keys.len() != value.len() {
                removed = true;
                if keys.is_empty() {
                    continue;
                }
                value = keys;
            }
        }
        params.extend_from_slice(&[(key >> 8) as u8, key as u8, (value.len() >> 8) as u8, value.len() as u8]);
        params.extend_from_slice(&value);
    }
    (at == stop).then_some((priority, target, params, removed))
}

/// Writes `name`, its longest suffix shared with the question's name as
/// a pointer into the question (the one part whose offsets stay).
fn write_name(out: &mut Vec<u8>, name: &[Vec<u8>], question: &[Vec<u8>], offsets: &[usize]) {
    for i in 0..name.len() {
        let rest = name.len() - i;
        if rest <= question.len() && same_name(&name[i..], &question[question.len() - rest..]) {
            write_plain(out, &name[..i], false);
            let p = offsets[question.len() - rest];
            out.extend_from_slice(&[0xC0 | (p >> 8) as u8, p as u8]);
            return;
        }
    }
    write_plain(out, name, true);
}

fn write_plain(out: &mut Vec<u8>, labels: &[Vec<u8>], terminate: bool) {
    for l in labels {
        out.push(l.len() as u8);
        out.extend_from_slice(l);
    }
    if terminate {
        out.push(0);
    }
}

/// The answer to an HTTPS or SVCB query with no addresses left in it
/// (§42): ipv4hint/ipv6hint come out of every HTTPS/SVCB record and A/AAAA
/// records are dropped, so a client connects only to what its own A
/// query returned (which, for a direct name, the forwarder has routed
/// first); everything else (ALPN, ECH, port, ...) passes as sent. The
/// original bytes come back when there is nothing to take out.
///
/// None when the message cannot be read, would come out longer, or, for
/// a name on the direct list (`direct`), holds a record for another name
/// (a CNAME's target, a TargetName other than "."): the client would go
/// on to a name the list may not cover.
pub fn without_addresses(answer: &[u8], direct: bool) -> Option<Vec<u8>> {
    sanitize_service_answer(answer, direct, false)
}

// Only DNS data that can be rewritten without changing an authentication proof is eligible.
fn unsigned_service_message(message: &[u8]) -> Option<bool> {
    if message.len()<12 || message[2]&0x7a!=0 || message[3]&0x7f!=0 { return Some(false); }
    let count = |i| usize::from(u16::from_be_bytes([message[i], message[i+1]]));
    if count(4)!=1 { return Some(false); }
    let mut at=read_name(message,12)?.1.checked_add(4)?;
    for _ in 0..count(6)+count(8)+count(10) {
        let (_,end)=read_name(message,at)?;
        let header=message.get(end..end+10)?;
        let kind=u16::from_be_bytes([header[0],header[1]]);
        let size=usize::from(u16::from_be_bytes([header[8],header[9]]));
        if matches!(kind,24|25|43|46|47|48|50|51|59|60|249|250)
            || (kind==41 && (header[6]&0x80!=0 || size!=0)) { return Some(false); }
        at=end.checked_add(10+size)?;
        if at>message.len() { return None; }
    }
    Some(at==message.len())
}

fn service_reply(query: &[u8], answer: Vec<u8>, direct: bool, protected_site: bool) -> Option<Vec<u8>> {
    if !direct && (unsigned_service_message(query)!=Some(true) || unsigned_service_message(&answer)!=Some(true)) {
        return Some(answer);
    }
    sanitize_service_answer(&answer,direct,protected_site)
}

fn sanitize_service_answer(answer: &[u8], direct: bool, strip_ech: bool) -> Option<Vec<u8>> {
    if answer.len() < 12 {
        return None;
    }
    let count = |i: usize| (answer[i] as usize) << 8 | answer[i + 1] as usize;
    if count(4) != 1 {
        return None;
    }
    let (qname, qend) = read_labels(answer, 12)?;
    if qend + 4 > answer.len() {
        return None;
    }
    let mut offsets = Vec::new();
    let mut at = 12;
    for l in &qname {
        offsets.push(at);
        at += 1 + l.len();
    }
    // A question written with a pointer: compress against nothing.
    let anchor: &[Vec<u8>] = if at + 1 == qend { &qname } else { &[] };

    let mut sections: [Vec<Record>; 3] = Default::default();
    let mut changed = false;
    let mut at = qend + 4;
    for (s, section) in sections.iter_mut().enumerate() {
        for _ in 0..count(6 + 2 * s) {
            let (owner, end) = read_labels(answer, at)?;
            let head: [u8; 8] = answer.get(end..end + 8)?.try_into().ok()?;
            let rtype = (head[0] as u16) << 8 | head[1] as u16;
            let length = answer.get(end + 8..end + 10)?;
            let data = end + 10;
            let stop = data + ((length[0] as usize) << 8 | length[1] as usize);
            if stop > answer.len() {
                return None;
            }
            at = stop;
            let p = match rtype {
                TYPE_A | TYPE_AAAA => {
                    changed = true;
                    continue;
                }
                TYPE_SVCB | TYPE_HTTPS => {
                    let (priority, target, params, removed) = svcb_without_hints(answer, data, stop, strip_ech)?;
                    if direct && (!same_name(&owner, &qname) || !target.is_empty()) {
                        return None;
                    }
                    changed |= removed;
                    vec![Part::Bytes(priority), Part::Plain(target), Part::Bytes(params)]
                }
                TYPE_CNAME | TYPE_NS | TYPE_PTR => parts(answer, data, stop, &[Shape::Name(true)])?,
                TYPE_DNAME => parts(answer, data, stop, &[Shape::Name(false)])?,
                TYPE_MX => parts(answer, data, stop, &[Shape::Fixed(2), Shape::Name(true)])?,
                TYPE_SRV => parts(answer, data, stop, &[Shape::Fixed(6), Shape::Name(false)])?,
                TYPE_SOA => parts(answer, data, stop, &[Shape::Name(true), Shape::Name(true), Shape::Fixed(20)])?,
                _ => vec![Part::Bytes(answer[data..stop].to_vec())],
            };
            section.push((owner, head, p));
        }
    }
    if !changed {
        return Some(answer.to_vec());
    }

    let mut out = answer[..12].to_vec();
    for (s, section) in sections.iter().enumerate() {
        out[6 + 2 * s] = (section.len() >> 8) as u8;
        out[7 + 2 * s] = section.len() as u8;
    }
    out.extend_from_slice(&answer[12..qend + 4]);
    for (owner, head, p) in sections.iter().flatten() {
        write_name(&mut out, owner, anchor, &offsets);
        out.extend_from_slice(head);
        let length_at = out.len();
        out.extend_from_slice(&[0, 0]);
        for part in p {
            match part {
                Part::Bytes(b) => out.extend_from_slice(b),
                Part::Name(n) => write_name(&mut out, n, anchor, &offsets),
                Part::Plain(n) => write_plain(&mut out, n, true),
            }
        }
        let length = out.len() - length_at - 2;
        out[length_at] = (length >> 8) as u8;
        out[length_at + 1] = length as u8;
    }
    (out.len() <= answer.len()).then_some(out)
}

// MARK: - The direct list

/// The direct list as the App sends it (§26.13), already expanded from
/// geosite/geoip: "example.com" or "domain:example.com" (the name and
/// its subdomains), "full:" (that name only), "keyword:" (contained
/// anywhere), "regexp:" (a regular expression), and "ipcidr:a.b.c.d/n"
/// (a name whose IPv4 answer falls in it). Anything else is ignored, so
/// an older App's plain list keeps working.
#[derive(Clone, Debug, Default)]
pub struct SplitRules {
    suffixes: Vec<String>,
    fulls: Vec<String>,
    keywords: Vec<String>,
    regexes: Vec<Regex>,
    ranges: Vec<(u32, u32)>,
    exceptions: Option<Box<SplitRules>>,
    direct_servers: Vec<String>,
    protected: Option<Arc<crate::egress_gate::ProtectedSites>>,
    tunnel_policy: Option<Arc<crate::rule_dns::Policy>>,
    company_rules: Option<Arc<CompanyDnsRules>>,
}

#[derive(Debug)]
struct CompanyDnsRules {
    matcher: SplitRules,
    status: CompanyDnsRulesStatus,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CompanyDnsRulesStatus {
    pub rule_count: usize,
    pub site_lists_pending: bool,
}

fn trim_domain(s: &str) -> String {
    s.to_lowercase().trim_matches(|c| c == '.' || c == ' ' || c == '*').to_string()
}

fn trim_dots(s: &str) -> String {
    s.trim_matches('.').to_lowercase()
}

/// "a.b.c.d" as a number.
pub fn ipv4(s: &str) -> Option<u32> {
    Ipv4Addr::from_str(s).ok().map(u32::from)
}

/// "a.b.c.d/n" as (first, last).
pub fn cidr_range(cidr: &str) -> Option<(u32, u32)> {
    let (base, bits) = cidr.split_once('/')?;
    let base = ipv4(base)?;
    let bits: u32 = bits.parse().ok()?;
    if bits > 32 {
        return None;
    }
    let mask: u32 = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
    Some((base & mask, (base & mask) | !mask))
}

/// Subtract address exceptions from static routes. Keep untouched entries as
/// written, and cover each surviving interval with the fewest CIDRs.
pub(crate) fn subtract_networks<'a>(networks: impl Iterator<Item = &'a str>, exceptions: &SplitRules) -> Vec<String> {
    fn cover(mut start: u64, end: u64, out: &mut Vec<String>) {
        while start < end {
            let alignment = (start as u32).trailing_zeros();
            let remaining = (end - start).ilog2();
            let bits = alignment.min(remaining);
            out.push(format!("{}/{}", Ipv4Addr::from(start as u32), 32 - bits));
            start += 1 << bits;
        }
    }
    let mut out = Vec::new();
    for network in networks {
        let Some((lo, hi)) = cidr_range(network) else { continue };
        let ranges = &exceptions.ranges;
        let first = ranges.partition_point(|r| r.1 < lo);
        let mut blocked = ranges[first..].iter().take_while(|r| r.0 <= hi).peekable();
        if blocked.peek().is_none() {
            out.push(network.to_owned());
            continue;
        }
        let end = u64::from(hi) + 1;
        let mut start = u64::from(lo);
        for &(from, to) in blocked {
            cover(start, u64::from(from), &mut out);
            start = start.max(u64::from(to) + 1);
        }
        cover(start, end, &mut out);
    }
    out
}

/// The last two labels ("www.siteb.com" -> "siteb.com").
pub fn site_name(name: &str) -> String {
    let n = trim_dots(name);
    let labels: Vec<&str> = n.split('.').filter(|l| !l.is_empty()).collect();
    let from = labels.len().saturating_sub(2);
    labels[from..].join(".")
}

impl SplitRules {
    pub fn new<S: AsRef<str>>(list: &[S]) -> Self {
        #[derive(serde::Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct TunnelDnsWire {
            #[serde(flatten)]
            config: crate::rule_dns::TunnelConfig,
            expanded_sites: Option<String>,
            #[serde(default)]
            site_lists_pending: bool,
        }

        let mut exceptions = Vec::new();
        let mut servers = Vec::new();
        let mut tunnel_policy = None;
        let mut rules = Self::from_entries(list.iter().filter_map(|raw| {
            let line = raw.as_ref().trim();
            if let Some(exception) = line.strip_prefix("except:") {
                exceptions.push(exception);
                None
            } else if let Some(server) = line.strip_prefix("directserver:") {
                servers.push(trim_dots(server));
                None
            } else if let Some(policy) = line.strip_prefix("tunneldns:") {
                tunnel_policy = serde_json::from_str::<TunnelDnsWire>(policy).ok().and_then(|wire| {
                    if wire.config.rules.len() > crate::rule_dns::MAX_COMPANY_RULES { return None; }
                    let names = wire.config.rules.iter().map(|rule| crate::rule_dns::company_rule(rule))
                        .collect::<Option<Vec<_>>>()?;
                    let policy = wire.config.dns.compile()?;
                    Some((wire, names, policy))
                });
                None
            } else {
                Some(line)
            }
        }));
        if !exceptions.is_empty() {
            rules.exceptions = Some(Box::new(Self::from_entries(exceptions.into_iter())));
        }
        servers.sort_unstable();
        rules.direct_servers = servers;
        if let Some((wire, names, policy)) = tunnel_policy {
            if !names.is_empty() {
                let uses_lists = names.iter().any(|name| name.starts_with("geosite:"));
                let status = CompanyDnsRulesStatus {
                    rule_count: names.len(),
                    site_lists_pending: wire.site_lists_pending || (uses_lists && wire.expanded_sites.is_none()),
                };
                // Only names can select a resolver. Expanded address entries
                // are ignored even if imported site data contains any.
                let names = names.iter().map(String::as_str).filter(|name| !name.starts_with("geosite:"));
                let expanded = wire.expanded_sites.as_deref().unwrap_or("").lines()
                    .filter(|line| !line.starts_with("ipcidr:"));
                rules.company_rules = Some(Arc::new(CompanyDnsRules {
                    matcher: Self::from_entries(names.chain(expanded)),
                    status,
                }));
            }
            rules.tunnel_policy = Some(Arc::new(policy));
        }
        rules
    }

    pub(crate) fn plain_tunnel_dns(&self) -> Vec<String> {
        self.tunnel_policy.iter().flat_map(|policy| policy.plain_servers())
            .chain(self.protected.iter().flat_map(|sites| sites.plain_dns_servers()))
            .map(|ip| ip.to_string()).collect()
    }

    pub(crate) fn uses_company_dns(&self, name: &str, gateway_suffixes: &[String]) -> bool {
        self.company_rules.as_ref().is_some_and(|rules| rules.status.site_lists_pending
            || rules.matcher.named_rule(name).is_some() || rules.matcher.matches_pattern(name))
            || crate::rule_dns::uses_company_dns(name, gateway_suffixes)
    }

    fn requires_address_route(&self, name: &str) -> bool {
        !self.protects_name(name) && !self.excludes_name(name) && self.has_ranges()
    }

    fn from_entries<'a>(list: impl Iterator<Item = &'a str>) -> Self {
        let mut r = SplitRules::default();
        for raw in list {
            let item = raw.trim_matches(|c: char| c == ' ' || c == '\t');
            if let Some(v) = item.strip_prefix("full:") {
                r.fulls.push(v.to_lowercase());
            } else if let Some(v) = item.strip_prefix("keyword:") {
                if !v.is_empty() {
                    r.keywords.push(v.to_lowercase());
                }
            } else if let Some(v) = item.strip_prefix("regexp:") {
                if let Ok(re) = Regex::new(v) {
                    r.regexes.push(re);
                }
            } else if let Some(v) = item.strip_prefix("ipcidr:") {
                if let Some(range) = cidr_range(v) {
                    r.ranges.push(range);
                }
            } else if let Some(v) = item.strip_prefix("domain:") {
                let d = trim_domain(v);
                if !d.is_empty() {
                    r.suffixes.push(d);
                }
            } else {
                let d = trim_domain(item);
                if !d.is_empty() && d.contains('.') && !d.contains(':') {
                    r.suffixes.push(d);
                }
            }
        }
        for names in [&mut r.suffixes, &mut r.fulls] {
            names.sort_unstable();
            names.dedup();
            names.shrink_to_fit();
        }
        r.ranges.sort_unstable();
        let mut end = 0;
        for range in &mut r.ranges {
            // Prefix maximum: an inner network cannot hide a broader one.
            end = end.max(range.1);
            range.1 = end;
        }
        r
    }

    pub fn has_ranges(&self) -> bool {
        !self.ranges.is_empty()
    }

    /// What `name` matched, for the panel (the rule's own name where
    /// there is one), or None.
    pub fn matches(&self, name: &str) -> Option<String> {
        let n = trim_dots(name);
        (!self.protects_name(&n)).then(|| self.direct_name(&n)).flatten()
    }

    pub(crate) fn direct_name(&self, name: &str) -> Option<String> {
        if name.is_empty() { return None; }
        if self.is_direct_server(name) { return Some(name.to_owned()); }
        if self.excludes_name(name) { return None; }
        self.named_rule(name).map(str::to_owned)
            .or_else(|| self.matches_pattern(name).then(|| site_name(name)))
    }

    pub(crate) fn matches_name(&self, name: &str) -> bool {
        !name.is_empty() && !self.excludes_name(name)
            && (self.named_rule(name).is_some() || self.matches_pattern(name))
    }

    pub(crate) fn excludes_name(&self, name: &str) -> bool {
        self.exceptions.as_ref().is_some_and(|rules| rules.matches_name(name))
    }

    pub(crate) fn has_exceptions(&self) -> bool {
        self.exceptions.is_some()
    }

    pub(crate) fn excludes_ip(&self, ip: Ipv4Addr) -> bool {
        self.exceptions.as_ref().is_some_and(|rules| rules.contains(ip))
    }

    pub(crate) fn has_ip_exceptions(&self) -> bool {
        self.exceptions.as_ref().is_some_and(|rules| rules.has_ranges())
    }

    pub(crate) fn effective_networks<'a>(&self, networks: impl Iterator<Item = &'a str>) -> Vec<String> {
        match &self.exceptions {
            Some(exceptions) if exceptions.has_ranges() => subtract_networks(networks, exceptions),
            _ => networks.map(str::to_owned).collect(),
        }
    }

    fn is_direct_server(&self, name: &str) -> bool {
        self.direct_servers.binary_search_by(|entry| entry.as_str().cmp(name)).is_ok()
    }

    /// Revalidate both DNS answers and existing dynamic routes with the same
    /// name and address context. Static, address-wide routes are handled separately.
    pub(crate) fn directs_address(&self, name: &str, name_matches: bool, ip: Ipv4Addr) -> bool {
        if self.protected.as_ref().is_some_and(|sites| sites.group_for_target(name, ip.into()).is_some()) {
            return false;
        }
        self.is_direct_server(name) || (!self.excludes_name(name) && !self.excludes_ip(ip)
            && (name_matches || self.contains_ip(ip)))
    }

    fn named_rule<'a>(&self, name: &'a str) -> Option<&'a str> {
        if self.fulls.binary_search_by(|entry| entry.as_str().cmp(name)).is_ok() { return Some(name); }
        let mut rest = name;
        loop {
            if self.suffixes.binary_search_by(|entry| entry.as_str().cmp(rest)).is_ok() { return Some(rest); }
            rest = rest.split_once('.')?.1;
        }
    }

    fn matches_pattern(&self, name: &str) -> bool {
        self.keywords.iter().any(|k| name.contains(k.as_str()))
            || self.regexes.iter().any(|re| re.is_match(name))
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        !self.protects_ip(ip) && !self.excludes_ip(ip) && self.contains_ip(ip)
    }

    fn contains_ip(&self, ip: Ipv4Addr) -> bool {
        let v = u32::from(ip);
        // The last range starting at or below v.
        let idx = self.ranges.partition_point(|r| r.0 <= v);
        idx > 0 && v <= self.ranges[idx - 1].1
    }

    pub(crate) fn with_protection(mut self, protection: Option<Arc<crate::egress_gate::ProtectedSites>>) -> Self {
        self.protected = protection;
        self
    }

    pub(crate) fn protects_ip(&self, ip: Ipv4Addr) -> bool {
        self.protected.as_ref().is_some_and(|sites| sites.group_for_ip(ip.into()).is_some())
    }

    pub(crate) fn protects_name(&self, name: &str) -> bool {
        self.protected.as_ref().is_some_and(|sites| sites.group_for(name).is_some())
    }

    fn protection_needs_addresses(&self, name: &str) -> bool {
        self.protected.as_ref().is_some_and(|sites| sites.name_needs_addresses(name))
    }

    fn protects_addresses(&self, name: &str, addresses: &[Ipv4Addr]) -> bool {
        self.protected.as_ref().is_some_and(|sites| sites.group_for_addresses(name, addresses.iter().copied().map(IpAddr::V4)).is_some())
    }
}

// MARK: - Upstream exchanges

/// "a.b.c.d", or "a.b.c.d:port" (the harness's upstreams).
fn server_address(server: &str, port: u16) -> Option<SocketAddrV4> {
    let (host, p) = match server.split_once(':') {
        Some((h, p)) => (h, p.parse().unwrap_or(port)),
        None => (server, port),
    };
    Some(SocketAddrV4::new(Ipv4Addr::from_str(host).ok()?, p))
}

fn upstream_socket(ty: Type, interface: Option<&InterfaceBinding>) -> io::Result<Socket> {
    let proto = if ty == Type::DGRAM { Protocol::UDP } else { Protocol::TCP };
    let s = crate::child_io::socket(Domain::IPV4, ty, Some(proto))?;
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    let _ = s.set_nosigpipe(true);
    if let Some(name) = interface {
        name.bind(&s)?;
    }
    Ok(s)
}

/// Resolve the interface once per configuration generation. Repeating
/// if_nametoindex for each packet is expensive on macOS; sockets still bind
/// before connect and an invalid index fails closed.
#[derive(Clone, PartialEq, Eq)]
struct InterfaceBinding {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    index: std::num::NonZeroU32,
    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    name: String,
}
impl InterfaceBinding {
    fn new(name: &str) -> Option<Self> {
        let c = std::ffi::CString::new(name).ok()?;
        let index = std::num::NonZeroU32::new(unsafe { libc::if_nametoindex(c.as_ptr()) })?;
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        { Some(Self { index }) }
        #[cfg(not(any(target_os = "macos", target_os = "ios")))]
        { let _ = index; Some(Self { name: name.into() }) }
    }
    fn pinned(name: &str, index: u32) -> Option<Self> {
        #[cfg(any(target_os="macos",target_os="ios"))]
        { let _=name; Some(Self {index:std::num::NonZeroU32::new(index)?}) }
        #[cfg(not(any(target_os="macos",target_os="ios")))]
        { let c=std::ffi::CString::new(name).ok()?; if unsafe{libc::if_nametoindex(c.as_ptr())}!=index{return None;} Self::new(name) }
    }
    fn bind(&self, socket: &Socket) -> io::Result<()> {
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        { socket.bind_device_by_index_v4(Some(self.index)) }
        #[cfg(not(any(target_os = "macos", target_os = "ios")))]
        { socket.bind_device(Some(self.name.as_bytes())) }
    }
}

pub(crate) fn same_id(answer: &[u8], query: &[u8]) -> bool {
    if answer.len() < 12 || query.len() < 12 || answer[..2] != query[..2]
        || answer[2] & 0x80 == 0 || answer[2] & 0x78 != query[2] & 0x78
        || answer[4..6] != [0, 1] || query[4..6] != [0, 1] {
        return false;
    }
    if let Some(qe)=plain_name_end(query,12) {
        if answer.get(12..qe).is_some_and(|name|name.eq_ignore_ascii_case(&query[12..qe])) {
            return answer.get(qe..qe+4)==query.get(qe..qe+4) && query.get(qe..qe+4).is_some();
        }
    }
    let Some((a, ae)) = read_labels(answer, 12) else { return false };
    let Some((q, qe)) = read_labels(query, 12) else { return false };
    same_name(&a, &q) && answer.get(ae..ae + 4) == query.get(qe..qe + 4)
        && query.get(qe..qe + 4).is_some()
}

/// Only addresses belonging to this question's validated IN CNAME chain.
/// Strip the query's EDNS trailer for the shared bounded decoder.
fn answer_addresses(answer: &[u8], query: &[u8]) -> Option<Vec<Ipv4Addr>> {
    // The overwhelmingly common single IN A answer needs no name maps. The
    // general CNAME/section decoder remains the oracle for every other shape.
    if answer.len()>=12 && query.len()>=12 && query[2]&0xf8==0 && answer[2]&0xfa==0x80
        && answer[3]&0x0f==0 && answer[..2]==query[..2] && answer[4..12]==[0,1,0,1,0,0,0,0] && query[4..6]==[0,1] {
        if let Some(qe)=plain_name_end(query,12) {
            if query.get(qe..qe+4)==Some(&[0,1,0,1]) && answer.get(qe..qe+4)==Some(&[0,1,0,1])
                && answer.get(12..qe).is_some_and(|name|name.eq_ignore_ascii_case(&query[12..qe])) {
                let owner=qe+4;
                let head=if answer.get(owner..owner+2)==Some(&[0xc0,12]) {Some(owner+2)}
                    else {plain_name_end(answer,owner).filter(|end|answer[owner..*end].eq_ignore_ascii_case(&query[12..qe]))};
                if let Some(head)=head {
                    if answer.len()==head+14 && answer.get(head..head+4)==Some(&[0,1,0,1])
                        && answer.get(head+8..head+10)==Some(&[0,4]) {
                        return Some(vec![Ipv4Addr::new(answer[head+10],answer[head+11],answer[head+12],answer[head+13])]);
                    }
                }
            }
        }
    }
    strict_answer_addresses(answer,query)
}

fn address_query(name: &str) -> Option<Vec<u8>> {
    let mut query = vec![0x51, 0x7a, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.trim_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 { return None; }
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0, 0, 1, 0, 1]);
    Some(query)
}

fn answer_ttl(answer: &[u8]) -> Option<u32> {
    let (_, end) = read_labels(answer, 12)?;
    let mut offset = end + 4;
    let count = u16::from_be_bytes(answer.get(6..8)?.try_into().ok()?);
    let mut ttl = crate::split_proxy::ANSWER_TTL;
    for _ in 0..count {
        let (_, start) = read_labels(answer, offset)?;
        let header = answer.get(start..start + 10)?;
        ttl = ttl.min(u32::from_be_bytes(header[4..8].try_into().ok()?));
        offset = start + 10 + usize::from(u16::from_be_bytes(header[8..10].try_into().ok()?));
    }
    Some(ttl)
}

fn needs_fallback(query: &[u8], reply: Option<&[u8]>) -> bool {
    let Some(reply) = reply else { return true };
    reply[3] & 0x0f == 3 || (question(query).is_some_and(|q| q.qtype == TYPE_A)
        && answer_addresses(reply, query).is_none_or(|addresses| addresses.is_empty()))
}

fn tunnel_dns_query(endpoint: &crate::rule_dns::Endpoint, query: &[u8], binding: &InterfaceBinding,
                    servers: &[String], port: u16, deadline: Instant, https: &crate::rule_dns::HttpsPool,
                    epoch: u64) -> Result<Vec<u8>, QueryError> {
    use crate::rule_dns::{connect_https, tcp_query, DeadlineStream, Endpoint};
    match endpoint {
        Endpoint::Plain(ip) => {
            let address = SocketAddrV4::new(*ip, 53);
            let quick = deadline.min(Instant::now() + Duration::from_millis(350));
            if let Ok(answer) = udp_exchange_to(query, address, Some(binding), quick) {
                if !is_truncated(&answer) { return Ok(answer); }
            }
            let socket = upstream_socket(Type::STREAM, Some(binding))?;
            socket.connect_timeout(&SockAddr::from(address), remaining(deadline).ok_or(QueryError::Timeout)?)?;
            tcp_query(DeadlineStream(socket.into(), deadline), query)
        }
        Endpoint::Https { host, port: https_port, .. } => https.query(epoch, endpoint, query, deadline, || {
            let address = host.parse::<Ipv4Addr>().ok().or_else(|| {
                let bootstrap = address_query(host)?;
                servers.iter().find_map(|server| {
                    let quick = deadline.min(Instant::now() + Duration::from_millis(350));
                    let raw = udp_exchange_until(&bootstrap, server, port, Some(binding), quick);
                    let raw = raw.filter(|answer| !is_truncated(answer)).or_else(|| {
                        tcp_exchange_until(&bootstrap, server, port, Some(binding), quick)
                    })?;
                    answer_addresses(&raw, &bootstrap)?.into_iter()
                        .find(|ip| crate::direct_routes::ordinary_unicast(*ip) && !crate::split_proxy::is_fake(*ip))
                })
            }).ok_or(QueryError::ServerFailure)?;
            let socket = upstream_socket(Type::STREAM, Some(binding))?;
            socket.connect_timeout(&SockAddr::from(SocketAddrV4::new(address, *https_port)), remaining(deadline).ok_or(QueryError::Timeout)?)?;
            connect_https(DeadlineStream(socket.into(), deadline), host)
        }),
    }
}
// A single absolute deadline, including retries and proxy bootstrap.
fn check_bound_dns(query: &[u8], servers: &[String], binding: &InterfaceBinding,
                   port: u16, deadline: Instant) -> Option<Vec<u8>> {
    servers.iter().find_map(|server| {
        let quick = deadline.min(Instant::now() + Duration::from_millis(200));
        udp_exchange_until(query, server, port, Some(binding), quick)
            .filter(|answer| !is_truncated(answer))
            .or_else(|| tcp_exchange_until(query, server, port, Some(binding), deadline))
            .filter(|answer| matches!(answer[3] & 0xf, 0 | 3))
    })
}

fn strict_answer_addresses(answer: &[u8], query: &[u8]) -> Option<Vec<Ipv4Addr>> {
    let (_,end)=read_labels(query,12)?;
    let mut question=query.get(..end+4)?.to_vec(); question[6..12].fill(0);
    crate::on_demand::dns_addresses(answer,&question)?.iter().map(|ip|ip.parse().ok()).collect()
}

fn remaining(deadline: Instant) -> Option<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    (!left.is_zero()).then_some(left)
}
fn read_exact_until(stream: &mut TcpStream, mut bytes: &mut [u8], deadline: Instant) -> Option<()> {
    while !bytes.is_empty() {
        stream.set_read_timeout(Some(remaining(deadline)?)).ok()?;
        match stream.read(bytes) {
            Ok(0) => return None,
            Ok(n) => bytes = &mut bytes[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    Some(())
}
fn read_framed_until(stream: &mut TcpStream, deadline: Instant) -> Option<Vec<u8>> {
    let mut head = [0;2]; read_exact_until(stream,&mut head,deadline)?;
    let length=u16::from_be_bytes(head) as usize; if length==0 { return None; }
    let mut out=vec![0;length]; read_exact_until(stream,&mut out,deadline)?; Some(out)
}
fn write_framed_until(stream: &mut TcpStream, message: &[u8], deadline: Instant) -> Option<()> {
    let length=u16::try_from(message.len()).ok()?;
    let mut frame=Vec::with_capacity(message.len()+2); frame.extend(length.to_be_bytes()); frame.extend(message);
    let mut bytes=frame.as_slice();
    while !bytes.is_empty() {
        stream.set_write_timeout(Some(remaining(deadline)?)).ok()?;
        match stream.write(bytes) {
            Ok(0) => return None,
            Ok(n) => bytes=&bytes[n..],
            Err(e) if e.kind()==io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    Some(())
}
fn udp_exchange_until(query: &[u8], server: &str, port: u16, interface: Option<&InterfaceBinding>, deadline: Instant) -> Option<Vec<u8>> {
    udp_exchange_to(query, server_address(server, port)?, interface, deadline).ok()
}

fn udp_exchange_to(query: &[u8], address: SocketAddrV4, interface: Option<&InterfaceBinding>, deadline: Instant) -> Result<Vec<u8>, QueryError> {
    let s = upstream_socket(Type::DGRAM, interface)?;
    s.connect(&SockAddr::from(address))?;
    s.set_write_timeout(Some(remaining(deadline).ok_or(QueryError::Timeout)?))?;
    if s.send(query)? != query.len() { return Err(QueryError::ServerFailure); }
    // Keep the full datagram capacity without allocating 64 KiB for every
    // small answer. Only recv's initialised prefix is copied into the result.
    let mut buffer = [std::mem::MaybeUninit::<u8>::uninit(); 65535];
    loop {
        s.set_read_timeout(Some(remaining(deadline).ok_or(QueryError::Timeout)?))?;
        let n = s.recv(&mut buffer)?;
        if n == 0 { return Err(QueryError::InvalidReply); }
        // socket2 guarantees the returned prefix has been initialised by recv.
        let received = unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), n) };
        if same_id(received, query) { return Ok(received.to_vec()); }
    }
}

#[cfg(test)]
fn udp_exchange(query: &[u8], server: &str, port: u16, interface: Option<&InterfaceBinding>, timeout: Duration) -> Option<Vec<u8>> {
    udp_exchange_until(query,server,port,interface,Instant::now()+timeout)
}
fn tcp_exchange_until(query: &[u8], server: &str, port: u16, interface: Option<&InterfaceBinding>, deadline: Instant) -> Option<Vec<u8>> {
    let addr=server_address(server,port)?;
    let s=upstream_socket(Type::STREAM,interface).ok()?;
    s.connect_timeout(&SockAddr::from(addr),remaining(deadline)?).ok()?;
    let mut stream: TcpStream=s.into();
    write_framed_until(&mut stream,query,deadline)?;
    let answer=read_framed_until(&mut stream,deadline)?;
    same_id(&answer,query).then_some(answer)
}

/// Each server in turn, within one absolute budget. Partial TCP reads/writes
/// consume the same budget instead of starting another socket timeout.
pub fn exchange(query: &[u8], servers: &[String], port: u16, interface: Option<&str>, timeout: Duration) -> Option<Vec<u8>> {
    let binding=match interface {Some(name)=>Some(InterfaceBinding::new(name)?),None=>None};
    exchange_bound(query, servers, port, binding.as_ref(), timeout, 0).map(|(_, reply)| reply)
}

const BACKUP_DELAY: Duration = Duration::from_millis(350);
const PREFER_BACKUP_FOR: Duration = Duration::from_secs(30);

fn exchange_bound(query: &[u8], servers: &[String], port: u16, interface: Option<&InterfaceBinding>,
                  timeout: Duration, first: usize) -> Option<(usize, Vec<u8>)> {
    let attempts = u32::try_from(servers.len().saturating_mul(2)).unwrap_or(u32::MAX);
    let deadline = Instant::now() + timeout.saturating_mul(attempts).min(Duration::from_secs(8));
    if servers.len() > 1 && timeout > BACKUP_DELAY {
        // A silent primary must not exhaust the system resolver's own timeout.
        // Try only peers in this DNS view, using the same interface binding.
        for offset in 0..servers.len() {
            remaining(deadline)?;
            let index = (first + offset) % servers.len();
            let server = &servers[index];
            if let Some(answer) = udp_exchange_until(query, server, port, interface, deadline.min(Instant::now() + BACKUP_DELAY)) {
                if !is_truncated(&answer) { return Some((index, answer)); }
                if let Some(full) = tcp_exchange_until(query, server, port, interface, deadline.min(Instant::now() + BACKUP_DELAY)) {
                    if !is_truncated(&full) { return Some((index, full)); }
                }
            }
        }
    }
    // Slow UDP-only and TCP-only resolvers retain the full transport attempts.
    exchange_until(query, servers, port, interface, timeout, deadline)
}

fn exchange_until(query: &[u8], servers: &[String], port: u16, interface: Option<&InterfaceBinding>,
                  attempt: Duration, deadline: Instant) -> Option<(usize, Vec<u8>)> {
    for (index, server) in servers.iter().enumerate() {
        remaining(deadline)?;
        if let Some(answer) = udp_exchange_until(query,server,port,interface,deadline.min(Instant::now()+attempt)) {
            if !is_truncated(&answer) { return Some((index, answer)); }
        }
        remaining(deadline)?;
        if let Some(answer) = tcp_exchange_until(query,server,port,interface,deadline.min(Instant::now()+attempt)) {
            if !is_truncated(&answer) { return Some((index, answer)); }
        }
    }
    None
}

pub fn read_framed<R: Read>(r: &mut R) -> Option<Vec<u8>> {
    read_framed_result(r).ok()
}

pub(crate) fn read_framed_result<R: Read>(r: &mut R) -> io::Result<Vec<u8>> {
    let mut head = [0u8; 2];
    r.read_exact(&mut head)?;
    let length = usize::from(u16::from_be_bytes(head));
    if length == 0 { return Err(io::ErrorKind::InvalidData.into()); }
    let mut out = vec![0u8; length];
    r.read_exact(&mut out)?;
    Ok(out)
}

pub fn write_framed<W: Write>(w: &mut W, message: &[u8]) -> io::Result<()> {
    let mut framed = Vec::with_capacity(message.len() + 2);
    framed.push((message.len() >> 8) as u8);
    framed.push((message.len() & 0xff) as u8);
    framed.extend_from_slice(message);
    w.write_all(&framed)
}

/// Bootstrap exception for the VPN gateway itself, called by the signed App
/// through the root service. Never a general resolver or a system fallback.
/// Direct/company site queries continue through the split forwarder.
static GATEWAY_INFLIGHT: AtomicUsize = AtomicUsize::new(0);
const MAX_GATEWAY_INFLIGHT: usize = 4;
pub struct GatewayPermit { deadline: Instant }
impl GatewayPermit {
    pub(crate) fn claim() -> Option<Self> {
        let mut count=GATEWAY_INFLIGHT.load(Ordering::Acquire);
        loop {
            if count>=MAX_GATEWAY_INFLIGHT {return None;}
            match GATEWAY_INFLIGHT.compare_exchange_weak(count,count+1,Ordering::AcqRel,Ordering::Acquire) {
                Ok(_) => break, Err(actual) => count=actual,
            }
        }
        Some(Self {deadline: Instant::now()+Duration::from_millis(2400)})
    }
    pub(crate) fn active(&self) -> bool { remaining(self.deadline).is_some() }
}
impl Drop for GatewayPermit { fn drop(&mut self) { GATEWAY_INFLIGHT.fetch_sub(1,Ordering::AcqRel); } }
pub fn resolve_gateway(host: &str, servers: &[String], physical_if: &str) -> Vec<String> {
    let Some(permit)=GatewayPermit::claim() else {return vec![]};
    resolve_gateway_with(&permit,host,servers,physical_if)
}
pub(crate) fn resolve_gateway_with(permit: &GatewayPermit, host: &str, servers: &[String], physical_if: &str) -> Vec<String> {
    if !permit.active() { return vec![]; }
    if let Ok(ip)=host.parse::<Ipv4Addr>() { return vec![ip.to_string()]; }
    let Some(mut query)=crate::on_demand::dns_query(host) else {return vec![]};
    let mut id=[0;2];
    if std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut id)).is_err() {return vec![];}
    query[..2].copy_from_slice(&id);
    let servers: Vec<_>=servers.iter().take(2).cloned().collect();
    let Some(binding)=InterfaceBinding::new(physical_if) else {return vec![]};
    let Some(left)=remaining(permit.deadline) else {return vec![]};
    let slots=(servers.len().max(1)*2) as u32;
    let Some((_, answer))=exchange_until(&query,&servers,53,Some(&binding),left/slots,permit.deadline) else {return vec![]};
    answer_addresses(&answer,&query).unwrap_or_default().iter().map(ToString::to_string).collect()
}

/// Only a fresh, explicit unheld reply permits system bootstrap. Unknown
/// service state remains fail closed; this applies to the gateway name only.
pub fn gateway_system_bootstrap(held:Option<bool>)->bool {held==Some(false)}

pub(crate) fn dhcp_dns(bytes: &[u8]) -> Vec<String> {
    if bytes.len()%4 != 0 {return vec![];}
    bytes.chunks_exact(4).map(|b| Ipv4Addr::new(b[0],b[1],b[2],b[3]).to_string()).collect()
}

/// Compatibility probe used only for the local port-conflict notice.
pub fn loopback_dns_busy(port:u16,timeout:Duration)->bool {
    if port==0||timeout.is_zero(){return false;}
    let deadline=Instant::now()+timeout.min(Duration::from_millis(500));
    (||->Option<()> {
        let socket=crate::child_io::socket(Domain::IPV4,Type::DGRAM,Some(Protocol::UDP)).ok()?;
        socket.connect(&SockAddr::from(SocketAddrV4::new(Ipv4Addr::LOCALHOST,port))).ok()?;
        socket.set_write_timeout(Some(remaining(deadline)?)).ok()?;
        let query=[0x41,0x43,1,0,0,1,0,0,0,0,0,0,9,b'l',b'o',b'c',b'a',b'l',b'h',b'o',b's',b't',0,0,1,0,1];
        if socket.send(&query).ok()?!=query.len(){return None;}
        socket.set_read_timeout(Some(remaining(deadline)?)).ok()?;
        let mut bytes=[std::mem::MaybeUninit::<u8>::uninit();512];
        (socket.recv(&mut bytes).ok()?>0).then_some(())
    })().is_some()
}

// MARK: - The forwarder

#[derive(Clone, Debug)]
pub struct Upstreams {
    /// The tunnel's DNS servers (connect hook), for every other name.
    pub tunnel: Vec<String>,
    /// The local network's DNS servers, for direct names.
    pub local: Vec<String>,
    /// Bind the local queries to this interface; None in tests.
    pub physical_if: Option<String>,
    /// Required for VPN queries. None means the tunnel is unavailable.
    pub tunnel_if: Option<String>,
}

/// Called with the list entry a direct name matched and its IPv4
/// addresses before the answer is returned; must return only once they
/// are routed direct.
pub type DirectHook = Box<dyn Fn(&str, &[Ipv4Addr]) + Send + Sync>;

/// A DNS observation is committed by the engine's serial event queue before
/// its answer is published. The epoch rejects old rules, networks and sessions.
pub struct Observation {
    pub epoch: u64,
    pub name: String,
    pub entry: Option<String>,
    pub addresses: Vec<Ipv4Addr>,
    pub direct: Vec<Ipv4Addr>,
}
pub type AnswerHook = Box<dyn Fn(Observation) -> bool + Send + Sync>;

/// The addresses to answer a protected name's A query with, None to keep
/// the resolver's (DESIGN §66.28). Called off the settings lock; must not
/// wait for the engine.
pub type ProtectedAnswerHook = Box<dyn Fn(&str, &[Ipv4Addr]) -> Option<Vec<Ipv4Addr>> + Send + Sync>;

/// A protected name's answer lives at most this long in other caches, so
/// a better entry found after a block is used within a minute (§66.28).
const PROTECTED_TTL: u32 = 60;

/// A plain NOERROR answer to an IN A `query` with these addresses.
fn a_answer(query: &[u8], addrs: &[Ipv4Addr], ttl: u32) -> Option<Vec<u8>> {
    let mut out = empty_answer(query)?;
    if out.len() < 16 || out[out.len() - 4..] != [0, 1, 0, 1] || addrs.is_empty() || addrs.len() > 16 {
        return None;
    }
    out[7] = addrs.len() as u8;
    for ip in addrs {
        out.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&[0, 4]);
        out.extend_from_slice(&ip.octets());
    }
    Some(out)
}

static NEXT_EPOCH: AtomicU64 = AtomicU64::new(1);
struct Settings {
    epoch: u64,
    rules: Arc<SplitRules>,
    upstreams: Upstreams,
    enabled: bool,
    physical_binding: Option<InterfaceBinding>,
    tunnel_binding: Option<InterfaceBinding>,
    tunnel_domains: Arc<Vec<String>>,
}

// Only the latest failed VPN A lookup is shown in the local panel.
struct DnsFailure {
    epoch: u64,
    observed: Instant,
    name: String,
    reason: &'static str,
}

type Acknowledged = (u64, Vec<Ipv4Addr>, Vec<Ipv4Addr>);

pub struct Inner {
    upstream_port: u16,
    timeout: Duration,
    settings: RwLock<Settings>,
    on_answer: Option<AnswerHook>,
    recent_failure: Mutex<Option<DnsFailure>>,
    /// A query went unanswered since the system cache was last refreshed
    /// for a recovery, and when that refresh was asked for (§94.7).
    recovery: Mutex<RecoveryFlush>,
    preferred_server: [Mutex<Option<(u64, usize, Instant)>>; 2],
    acknowledged: Mutex<HashMap<String, Acknowledged>>,
    // The last four names share one allocation, separated by NUL. Most
    // addresses still have exactly one name.
    names: Mutex<HashMap<Ipv4Addr, String>>,
    on_direct: Option<DirectHook>,
    protected_answer: RwLock<Option<ProtectedAnswerHook>>,
    /// Names that go through a proxy (§69): answered from its own range.
    proxy: RwLock<Option<Arc<crate::split_proxy::Routing>>>,
    inflight: AtomicUsize,
    /// [company DNS, direct/local DNS, proxy DNS] exchanges in progress.
    path_inflight: [AtomicUsize; 3],
    tunnel_https: crate::rule_dns::HttpsPool,
    pool: Pool,
}

struct PathSlot<'a>(&'a AtomicUsize);
impl Drop for PathSlot<'_> { fn drop(&mut self) { self.0.fetch_sub(1, Ordering::AcqRel); } }
impl<'a> PathSlot<'a> {
    fn claim(path: &'a AtomicUsize, limit: usize) -> Option<Self> {
        if path.fetch_add(1, Ordering::AcqRel) < limit { return Some(Self(path)); }
        path.fetch_sub(1, Ordering::AcqRel);
        None
    }
}

type Job = Box<dyn FnOnce(&Inner) + Send>;

/// Workers that stay for a while after their last job and then leave:
/// no thread is started per query under load, none is kept when idle.
#[derive(Default)]
struct Pool {
    state: Mutex<PoolState>,
    ready: Condvar,
}

#[derive(Default)]
struct PoolState {
    jobs: std::collections::VecDeque<Job>,
    idle: usize,
    workers: usize,
}

impl Inner {
    fn remember(&self, ips: &[Ipv4Addr], name: &str) {
        if ips.is_empty() {
            return;
        }
        let clean = trim_dots(name);
        if clean.contains('\0') { return; }
        let mut names = self.names.lock().unwrap();
        for ip in ips {
            if names.len() >= NAME_CACHE_LIMIT && !names.contains_key(ip) {
                names.clear();
            }
            let recent = names.entry(*ip).or_default();
            if recent.rsplit('\0').next() == Some(clean.as_str()) { continue; }
            let mut offset = 0;
            let previous = recent.split_inclusive('\0').find_map(|name| {
                let start = offset;
                offset += name.len();
                (name.strip_suffix('\0') == Some(clean.as_str())).then_some(start..offset)
            });
            if let Some(range) = previous {
                recent.drain(range);
            } else if recent.bytes().filter(|byte| *byte == 0).count() >= 3 {
                recent.drain(..=recent.find('\0').expect("at least three separators"));
            }
            if !recent.is_empty() { recent.push('\0'); }
            recent.push_str(&clean);
        }
    }

    fn reroute_intent(&self, ip: Ipv4Addr) -> crate::reroute::Intent {
        let rules = {
            let settings = self.settings.read().unwrap();
            if !settings.enabled { return Default::default(); }
            settings.rules.clone()
        };
        let proxy = self.proxy.read().unwrap().clone();
        let known = self.names.lock().unwrap();
        let mut names = known.get(&ip).into_iter().flat_map(|names| names.split('\0'));
        let protected = rules.protects_ip(ip) || names.clone().any(|name| rules.protects_name(name));
        let relay = proxy.as_ref().is_some_and(|proxy| proxy.takes_real_address(ip, names.clone(), &rules, protected));
        let direct = !relay && !protected && names.any(|name| rules.directs_address(name, rules.direct_name(name).is_some(), ip));
        crate::reroute::Intent { relay, direct, protected }
    }

    fn reroute_tunnel(&self) -> Option<String> {
        let settings = self.settings.read().unwrap();
        if !settings.enabled || settings.tunnel_binding.is_none() { return None; }
        settings.upstreams.tunnel_if.clone()
    }

    fn direct(&self, entry: &str, ips: &[Ipv4Addr]) {
        if let Some(hook) = &self.on_direct {
            hook(entry, ips);
        }
    }

    /// The answer to send back, or None when there is none to give (the
    /// client then retries or moves on to the next server).
    pub fn resolve(&self, query: &[u8]) -> Option<Vec<u8>> {
        self.resolve_in_session(query, None)
    }

    fn record_dns_failure(&self, epoch: u64, name: &str, reason: &'static str) {
        let settings = self.settings.read().unwrap();
        if !settings.enabled || settings.epoch != epoch || name.is_empty()
            || !name.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_')) {
            return;
        }
        *self.recent_failure.lock().unwrap() = Some(DnsFailure {
            epoch, observed: Instant::now(), name: name.to_owned(), reason,
        });
    }

    pub(crate) fn dns_health(&self, proxy: Option<&crate::split_proxy::Routing>, include_tunnel: bool) -> Vec<RouteHealth> {
        let settings = self.settings.read().unwrap();
        if !settings.enabled { return Vec::new(); }
        let epoch = settings.epoch;
        let mut rows = Vec::new();
        if include_tunnel && settings.tunnel_binding.is_some() && settings.upstreams.tunnel_if != settings.upstreams.physical_if {
            if let Some(policy) = &settings.rules.tunnel_policy {
                rows.push(policy.route_health(epoch, "tunnel".into(), None));
            }
            if let Some(sites) = &settings.rules.protected {
                rows.extend(sites.dns_health(epoch));
            }
        }
        if let Some(proxy) = proxy { proxy.append_dns_health(epoch, &mut rows); }
        rows
    }

    pub(crate) fn recent_dns_notice(&self) -> Option<String> {
        let settings = self.settings.read().unwrap();
        let mut recent = self.recent_failure.lock().unwrap();
        let issue = recent.as_ref()?;
        if !settings.enabled || settings.epoch != issue.epoch || issue.observed.elapsed() >= Duration::from_secs(60) {
            *recent = None;
            return None;
        }
        Some(format!("最近一分钟，{} 查询失败：{}", issue.name, issue.reason))
    }

    fn resolve_in_session(&self, query: &[u8], session: Option<&std::sync::atomic::AtomicBool>) -> Option<Vec<u8>> {
        self.resolve_with(query, session, false)
    }

    /// A failed upstream A lookup may leave a negative entry in the system
    /// cache after this forwarder answers again (§94.7, §94.11). Only real
    /// upstream A outcomes are tracked, per path, so synthetic AAAA/proxy
    /// replies, background PTR timeouts, and stale-epoch drops neither mask
    /// failures nor trigger idle 30-second cache flushes.
    fn note_outcome(&self, path: RecoveryPath, succeeded: bool) {
        if self.recovery.lock().unwrap().on_outcome(path, succeeded, Instant::now()) {
            crate::reroute::request(crate::reroute::DNS_RECOVERED);
        }
    }

    /// A name's IPv4 addresses by the ordinary split, proxy rules skipped:
    /// a proxy running on this Mac connecting for its own upstream (§69).
    /// Direct names get their direct route first, as for any lookup.
    pub fn resolve_plain(&self, name: &str) -> Vec<Ipv4Addr> {
        let Some(query) = address_query(name) else { return Vec::new() };
        self.resolve_with(&query, None, true).map(|answer| ipv4_answers(&answer)).unwrap_or_default()
    }

    pub(crate) fn current(&self, epoch: u64, session: Option<&AtomicBool>) -> bool {
        let settings = self.settings.read().unwrap();
        settings.enabled && settings.epoch == epoch && session.is_none_or(|live| live.load(Ordering::Acquire))
    }

    fn resolve_with(&self, query: &[u8], session: Option<&std::sync::atomic::AtomicBool>, skip_proxy: bool) -> Option<Vec<u8>> {
        let q = question(query)?;
        let (epoch, rules, up, physical_binding, tunnel_binding, tunnel_domains) = {
            let settings = self.settings.read().unwrap();
            if !settings.enabled || session.is_some_and(|live| !live.load(Ordering::Acquire)) { return None; }
            (settings.epoch, settings.rules.clone(), settings.upstreams.clone(), settings.physical_binding.clone(),
             settings.tunnel_binding.clone(), settings.tunnel_domains.clone())
        };
        let clean_name = trim_dots(&q.name);
        let direct_server = rules.is_direct_server(&clean_name);
        let protected_name = rules.protects_name(&clean_name);
        let protection_needs_addresses = protected_name && rules.protection_needs_addresses(&clean_name);
        let proxy = self.proxy.read().unwrap().clone().filter(|_| !skip_proxy);
        // Ordinary proxy rules must not return a synthetic address for the
        // proxy's own upstream (§69.21). Explicit exit protection still
        // applies, including rules that can only be checked after resolution.
        let proxied = proxy.as_ref().filter(|_| !direct_server || protected_name);
        // Proxy-only mode models its ordinary local DNS as the tunnel
        // upstream. Only a distinct, bound tunnel can answer tunnel fallback.
        let company = tunnel_binding.as_ref().filter(|_| up.tunnel_if != up.physical_if);
        let company_reply = || {
            if !self.current(epoch, session) { return None; }
            let binding = company?;
            exchange_bound(query, &up.tunnel, self.upstream_port, Some(binding), self.timeout, 0).map(|(_, reply)| reply)
        };
        if let Some(proxy) = proxied {
            if let Some((index, policy)) = proxy.dns_for_name(&clean_name) {
                if q.qtype != TYPE_A { return empty_answer(query); }
                let _slot = PathSlot::claim(&self.path_inflight[2], 16)?;
                let duration = Duration::from_secs(2);
                let send = |endpoint: &Endpoint, deadline: Instant| {
                    if !self.current(epoch, session) || !proxy.dns_is_current(&clean_name, index, &policy) {
                        return Err(QueryError::ServerFailure);
                    }
                    proxy.query_dns(index, &policy, endpoint, query, deadline)
                };
                let mut reply = policy.exchange(query, epoch, duration, send);
                if !self.current(epoch, session) || !proxy.dns_is_current(&clean_name, index, &policy) { return None; }
                if let Some(target) = policy.fallback.as_ref().filter(|_| needs_fallback(query, reply.as_deref())) {
                    policy.record_fallback(epoch);
                    match target {
                        FallbackTarget::RouteDefault => {
                            let ttl = crate::split_proxy::ANSWER_TTL;
                            let fake = proxy.answer_with_dns(&clean_name, &policy, None, ttl)?;
                            self.note_outcome(RecoveryPath::Proxy, true);
                            return a_answer(query, &[fake], ttl);
                        }
                        FallbackTarget::Tunnel => reply = company_reply().or(reply),
                        FallbackTarget::Custom(endpoint) => reply = exchange_endpoint(query, endpoint, duration, send).ok().or(reply),
                    }
                }
                if !self.current(epoch, session) { return None; }
                let Some(reply) = reply else {
                    self.record_dns_failure(epoch, &q.name, "代理 DNS 未返回有效应答");
                    self.note_outcome(RecoveryPath::Proxy, false);
                    return None;
                };
                self.note_outcome(RecoveryPath::Proxy, answer_succeeded(Some(&reply)));
                if reply[3] & 0x0f != 0 { return Some(reply); }
                let Some(ip) = answer_addresses(&reply, query)?.into_iter().find(|ip| {
                    crate::direct_routes::ordinary_unicast(*ip) && !crate::split_proxy::is_fake(*ip)
                }) else { return empty_answer(query) };
                let ttl = answer_ttl(&reply)?;
                let fake = proxy.answer_with_dns(&clean_name, &policy, Some(ip), ttl)?;
                return a_answer(query, &[fake], ttl);
            }
            if !protection_needs_addresses {
                let route = proxy.answer(&clean_name).or_else(|| {
                    (protected_name && proxy.local_egress_active() && !proxy.name_needs_addresses(&clean_name))
                        .then(|| proxy.answer_local_protected(&clean_name, &[])).flatten()
                });
                if let Some(ip) = route {
                    return if q.qtype == TYPE_A { a_answer(query, &[ip], crate::split_proxy::ANSWER_TTL) } else { None }
                        .or_else(|| empty_answer(query));
                }
            }
            // Already proxied by its address: other types (HTTPS address
            // hints above all) must not point around the proxy.
            if q.qtype != TYPE_A && (proxy.knows(&clean_name) || proxy.name_needs_addresses(&clean_name)) {
                return empty_answer(query);
            }
        }
        let direct_name = rules.direct_name(&clean_name);
        let direct_by_name = direct_name.is_some() && !protected_name;
        let uses_local_dns = direct_by_name && (!rules.has_ip_exceptions() || direct_server);
        if q.qtype == TYPE_AAAA { return empty_answer(query); }
        let custom = if !skip_proxy && !direct_by_name && !protection_needs_addresses && up.tunnel_if != up.physical_if {
            let dns = if protected_name {
                rules.protected.as_ref().and_then(|sites| sites.dns_for_name(&clean_name))
            } else {
                rules.tunnel_policy.as_deref()
            };
            dns.filter(|_| !rules.uses_company_dns(&clean_name, &tunnel_domains) && !rules.requires_address_route(&clean_name)
                && !proxy.as_ref().is_some_and(|proxy| proxy.table().needs_dns_to_route(&clean_name)))
        } else {
            None
        };
        let (servers, interface) = if uses_local_dns {
            let binding = if up.physical_if.is_some() { Some(physical_binding.as_ref()?) } else { None };
            (&up.local, binding)
        } else {
            // Never create an unbound VPN socket, including before connect,
            // after a drop, or while an interface change is being confirmed.
            if q.qtype == TYPE_A && ((custom.is_none() && up.tunnel.is_empty()) || tunnel_binding.is_none()) {
                self.record_dns_failure(epoch, &q.name, "VPN DNS 尚未就绪");
                if !skip_proxy { self.note_outcome(RecoveryPath::Tunnel, false); }
                return None;
            }
            (&up.tunnel, Some(tunnel_binding.as_ref()?))
        };
        let slot = PathSlot::claim(&self.path_inflight[usize::from(uses_local_dns)], PATH_INFLIGHT)?;
        let preference = &self.preferred_server[usize::from(uses_local_dns)];
        let first = if servers.len() > 1 {
            preference.lock().unwrap().filter(|(generation, index, since)|
                *generation == epoch && *index < servers.len() && since.elapsed() < PREFER_BACKUP_FOR
            ).map_or(0, |(_, index, _)| index)
        } else { 0 };
        let original = || exchange_bound(query, servers, self.upstream_port, interface, self.timeout, first)
            .map(|(index, answer)| {
                if first != index && self.settings.read().unwrap().epoch == epoch {
                    *preference.lock().unwrap() = Some((epoch, index, Instant::now()));
                }
                answer
            });
        let answer = if let Some(policy) = custom {
            let binding = company?;
            let duration = if policy.config.doh { crate::rule_dns::TUNNEL_DOH_BUDGET } else { Duration::from_millis(700) };
            let send = |endpoint: &Endpoint, deadline: Instant| {
                if !self.current(epoch, session) { return Err(QueryError::ServerFailure); }
                tunnel_dns_query(endpoint, query, binding, &up.tunnel, self.upstream_port,
                    deadline, &self.tunnel_https, epoch)
            };
            let answer = policy.exchange(query, epoch, duration, send);
            if let Some(target) = policy.fallback.as_ref().filter(|_| needs_fallback(query, answer.as_deref()) && self.current(epoch, session)) {
                policy.record_fallback(epoch);
                match target {
                    FallbackTarget::RouteDefault | FallbackTarget::Tunnel => original().or(answer),
                    FallbackTarget::Custom(endpoint) => exchange_endpoint(query, endpoint, duration, send).ok().or(answer),
                }
            } else {
                answer
            }
        } else {
            original()
        };
        drop(slot);
        if !self.current(epoch, session) {
            return None;
        }
        let path = if uses_local_dns { RecoveryPath::Local } else { RecoveryPath::Tunnel };
        if custom.is_some() && answer.is_none() {
            if q.qtype == TYPE_A {
                self.record_dns_failure(epoch, &q.name, "自定义 DNS 未返回有效应答");
                if !skip_proxy { self.note_outcome(path, false); }
            }
            return None;
        }
        if !uses_local_dns && q.qtype == TYPE_A {
            let reason = match answer.as_ref().map(|a| a[3] & 0x0f) {
                None => Some("VPN DNS 未返回有效应答"),
                Some(3) => Some("VPN DNS 返回域名不存在（NXDOMAIN）"),
                Some(2) => Some("VPN DNS 解析失败（SERVFAIL）"),
                Some(5) => Some("VPN DNS 拒绝查询（REFUSED）"),
                _ => None,
            };
            if let Some(reason) = reason { self.record_dns_failure(epoch, &q.name, reason); }
        }
        if q.qtype == TYPE_A && !skip_proxy {
            self.note_outcome(path, answer_succeeded(answer.as_deref()));
        }
        let answer = answer?;
        let mut addresses = if q.qtype == TYPE_A && answer[3] & 0x0f == 0 {
            answer_addresses(&answer, query)?
        } else { Vec::new() };
        addresses.sort_unstable(); addresses.dedup();
        let protected = protected_name && (!protection_needs_addresses || rules.protects_addresses(&clean_name, &addresses));
        // Proxy address rules (geoip, networks, §69, §71 D1-A) after the direct
        // list's names and before its addresses: the DNS answer decides, then
        // the app gets our address and the proxy gets the name (and checks exit
        // if protected). In proxy-only mode (§71 D2-A), an answer hitting a
        // protected IP rule with no proxy also routes through our local relay.
        if q.qtype == TYPE_A {
            if let Some(ip) = proxied.and_then(|p| p.answer_resolved(&clean_name, &addresses, !direct_by_name)) {
                if self.settings.read().unwrap().epoch != epoch { return None; }
                return a_answer(query, &[ip], crate::split_proxy::ANSWER_TTL).or_else(|| empty_answer(query));
            }
            if let Some(proxy) = proxy.as_ref().filter(|p| p.local_egress_active()) {
                if rules.protects_addresses(&clean_name, &addresses) {
                    let ip = proxy.answer_local_protected(&clean_name, &addresses)?;
                    if self.settings.read().unwrap().epoch != epoch { return None; }
                    return a_answer(query, &[ip], crate::split_proxy::ANSWER_TTL).or_else(|| empty_answer(query));
                }
            }
        }
        let direct: Vec<_> = addresses.iter().copied()
            .filter(|ip| crate::direct_routes::ordinary_unicast(*ip) && rules.directs_address(&clean_name, direct_name.is_some(), *ip)).collect();
        let entry = direct_name.filter(|_| !direct.is_empty());
        if self.settings.read().unwrap().epoch != epoch { return None; }
        if q.qtype == TYPE_A {
            if let Some(hook) = &self.on_answer {
                let name = trim_dots(&q.name);
                let duplicate = self.acknowledged.lock().unwrap().get(&name)
                    .is_some_and(|(seen,ips,allowed)|*seen==epoch&&*ips==addresses&&*allowed==direct);
                if !duplicate {
                    if !hook(Observation { epoch, name: name.clone(), entry: entry.clone(), addresses: addresses.clone(), direct: direct.clone() }) {
                        self.acknowledged.lock().unwrap().clear();
                        return None;
                    }
                    let current = self.settings.read().unwrap();
                    if current.epoch != epoch { return None; }
                    let mut known = self.acknowledged.lock().unwrap();
                    if known.len() >= NAME_CACHE_LIMIT
                        || known.values().map(|v| v.1.len() + v.2.len()).sum::<usize>() + addresses.len() + direct.len() > 8192 { known.clear(); }
                    known.insert(name, (epoch, addresses.clone(), direct.clone()));
                }
            }
        }

        // A protected name answers with entries whose exit was verified when
        // the controller knows better ones, always with a short TTL (§66.28).
        let protected_answer = (protected && q.qtype == TYPE_A && !addresses.is_empty()).then(|| {
            let steered = self.protected_answer.read().unwrap().as_ref()
                .and_then(|hook| hook(&trim_dots(&q.name), &addresses))
                .filter(|ips| !ips.is_empty());
            let ttl = if custom.is_some() { answer_ttl(&answer).unwrap_or(0).min(PROTECTED_TTL) } else { PROTECTED_TTL };
            a_answer(query, steered.as_deref().unwrap_or(&addresses), ttl)
        }).flatten();

        // Legacy harness hook is protected against concurrent updates too.
        // Production uses on_answer, which commits under the engine's queue.
        let settings = self.settings.read().unwrap();
        if settings.epoch != epoch { return None; }
        if !direct.is_empty() {
            self.direct(entry.as_deref().unwrap_or(&site_name(&q.name)), &direct);
        }
        if let Some(reply) = &protected_answer {
            self.remember(&ipv4_answers(reply), &q.name);
        } else {
            self.remember(&addresses, &q.name);
        }
        let bytes = if is_service(q.qtype) {
            if rules.protected.is_some() {
                service_reply(query, answer, uses_local_dns, protected)
            } else {
                sanitize_service_answer(&answer, uses_local_dns, false)
            }
        } else {
            Some(protected_answer.unwrap_or(answer))
        };
        drop(settings);
        bytes.or_else(|| empty_answer(query))
    }

    /// Runs `job` on a pooled worker unless MAX_INFLIGHT are queued or
    /// busy (then it is dropped: the client asks again).
    fn spawn(self: &Arc<Self>, job: impl FnOnce(&Inner) + Send + 'static) {
        if self.inflight.fetch_add(1, Ordering::AcqRel) >= MAX_INFLIGHT {
            self.inflight.fetch_sub(1, Ordering::AcqRel);
            return;
        }
        let mut state = self.pool.state.lock().unwrap();
        state.jobs.push_back(Box::new(job));
        if state.idle > 0 {
            drop(state);
            self.pool.ready.notify_one();
            return;
        }
        state.workers += 1;
        drop(state);
        let inner = Arc::clone(self);
        let started = std::thread::Builder::new()
            .name("ac-dns".into())
            .stack_size(WORKER_STACK)
            .spawn(move || inner.work());
        if started.is_err() {
            let mut state = self.pool.state.lock().unwrap();
            state.workers -= 1;
            if state.workers == 0 {
                let dropped = state.jobs.len();
                state.jobs.clear();
                self.inflight.fetch_sub(dropped, Ordering::AcqRel);
            }
        }
    }

    fn work(&self) {
        let mut state = self.pool.state.lock().unwrap();
        let mut idle_deadline = None;
        loop {
            if let Some(job) = state.jobs.pop_front() {
                drop(state);
                idle_deadline = None;
                job(self);
                self.tunnel_https.expire();
                self.inflight.fetch_sub(1, Ordering::AcqRel);
                state = self.pool.state.lock().unwrap();
                continue;
            }
            let now = Instant::now();
            let retire_at = *idle_deadline.get_or_insert(now + WORKER_IDLE);
            state.idle += 1;
            // The last busy worker closes idle HTTPS sockets while the
            // forwarder is quiet, using the existing DNS worker wait.
            let wake_at = if state.idle == state.workers {
                self.tunnel_https.expire().map_or(retire_at, |expires| expires.min(retire_at))
            } else {
                retire_at
            };
            let (next, _) = self.pool.ready.wait_timeout(state, wake_at.saturating_duration_since(now)).unwrap();
            state = next;
            state.idle -= 1;
            if Instant::now() >= retire_at && state.jobs.is_empty() {
                state.workers -= 1;
                return;
            }
        }
    }
}

struct Listening {
    /// Writing a byte here ends the listening thread.
    wake: std::os::fd::OwnedFd,
    thread: JoinHandle<()>,
    replies: Arc<Replies>,
}

/// Workers own this gate, never a copy of the listener's descriptor. Closing
/// it only waits for a nonblocking UDP send, not DNS or an engine callback.
struct Replies {
    active: std::sync::atomic::AtomicBool,
    udp: Mutex<Option<UdpSocket>>,
}

impl Replies {
    fn close(&self) {
        self.active.store(false, Ordering::Release);
        self.udp.lock().unwrap().take();
    }

    fn send(&self, answer: &[u8], peer: std::net::SocketAddr) -> bool {
        self.udp.lock().unwrap().as_ref().is_some_and(|socket| {
            socket.send_to(answer, peer).is_ok_and(|written| written == answer.len())
        })
    }
}

pub struct Forwarder {
    inner: Arc<Inner>,
    listen: SocketAddrV4,
    listening: Mutex<Option<Listening>>,
}

fn listener(ty: Type, address: SocketAddrV4) -> io::Result<Socket> {
    let proto = if ty == Type::DGRAM { Protocol::UDP } else { Protocol::TCP };
    let s = crate::child_io::socket(Domain::IPV4, ty, Some(proto))?;
    s.set_reuse_address(true)?;
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    s.set_nosigpipe(true)?;
    s.bind(&SockAddr::from(address))?;
    if ty == Type::STREAM {
        s.listen(16)?;
    }
    Ok(s)
}

impl Forwarder {
    pub fn new(listen: SocketAddrV4, upstream_port: u16, timeout: Duration, direct: Vec<String>,
               upstreams: Upstreams, on_direct: Option<DirectHook>) -> Self {
        Self::with_answer_hook(listen, upstream_port, timeout, direct, upstreams, on_direct, None)
    }

    pub fn with_answer_hook(listen: SocketAddrV4, upstream_port: u16, timeout: Duration,
        direct: Vec<String>, upstreams: Upstreams, on_direct: Option<DirectHook>, on_answer: Option<AnswerHook>) -> Self {
        let physical_binding = upstreams.physical_if.as_deref().and_then(InterfaceBinding::new);
        let tunnel_binding = upstreams.tunnel_if.as_deref().and_then(InterfaceBinding::new);
        let epoch = NEXT_EPOCH.fetch_add(1, Ordering::Relaxed);
        let tunnel_https = crate::rule_dns::HttpsPool::default();
        tunnel_https.reset(epoch);
        Forwarder {
            inner: Arc::new(Inner {
                upstream_port,
                timeout,
                settings: RwLock::new(Settings { epoch,
                    rules: Arc::new(SplitRules::new(&direct)), upstreams, enabled: true, physical_binding, tunnel_binding,
                    tunnel_domains: Arc::default() }),
                on_answer,
                recent_failure: Mutex::default(),
                recovery: Mutex::default(),
                preferred_server: Default::default(),
                acknowledged: Mutex::new(HashMap::new()),
                names: Mutex::new(HashMap::new()),
                on_direct,
                protected_answer: RwLock::new(None),
                proxy: RwLock::new(None),
                inflight: AtomicUsize::new(0),
                path_inflight: Default::default(),
                tunnel_https,
                pool: Pool::default(),
            }),
            listen,
            listening: Mutex::new(None),
        }
    }

    pub fn inner(&self) -> &Arc<Inner> {
        &self.inner
    }

    pub(crate) fn set_protected_answer_hook(&self, hook: Option<ProtectedAnswerHook>) {
        *self.inner.protected_answer.write().unwrap() = hook;
    }

    /// Proxied names (§69); None = no proxy rules.
    /// The only way to start a new settings epoch. Queries carry the epoch
    /// they started under; the DoH pool must move with it, or every custom
    /// DNS query fails before connecting (2026-12-04: turning exit
    /// protection on while connected left protected names unresolvable).
    fn advance_epoch(&self, settings: &mut Settings) {
        settings.epoch = NEXT_EPOCH.fetch_add(1, Ordering::Relaxed);
        self.inner.tunnel_https.reset(settings.epoch);
    }

    pub fn set_proxy(&self, routing: Option<Arc<crate::split_proxy::Routing>>) {
        let mut settings = self.inner.settings.write().unwrap();
        *self.inner.proxy.write().unwrap() = routing;
        self.inner.acknowledged.lock().unwrap().clear();
        self.advance_epoch(&mut settings);
    }

    pub fn set_rules(&self, direct: &[String]) {
        self.set_parsed_rules(SplitRules::new(direct));
    }

    pub(crate) fn set_parsed_rules(&self, parsed: SplitRules) {
        let mut settings = self.inner.settings.write().unwrap();
        settings.rules = Arc::new(parsed);
        self.inner.acknowledged.lock().unwrap().clear();
        self.advance_epoch(&mut settings);
    }

    pub fn set_upstreams(&self, upstreams: Upstreams) {
        self.update_upstreams(upstreams, None, false, &[]);
    }
    pub(crate) fn set_pinned_upstreams(&self, upstreams: Upstreams, index: Option<u32>, domains: &[String]) {
        self.update_upstreams(upstreams, index, true, domains);
    }
    fn update_upstreams(&self, upstreams: Upstreams, pinned: Option<u32>, require_pin: bool, domains: &[String]) {
        let mut settings=self.inner.settings.write().unwrap();
        self.inner.acknowledged.lock().unwrap().clear();
        settings.physical_binding=upstreams.physical_if.as_deref().and_then(InterfaceBinding::new);
        settings.tunnel_binding=upstreams.tunnel_if.as_deref().and_then(|name| {
            if require_pin {pinned.and_then(|index|InterfaceBinding::pinned(name,index))}
            else {InterfaceBinding::new(name)}
        });
        if settings.tunnel_domains.as_slice() != domains {
            settings.tunnel_domains = Arc::new(domains.to_vec());
        }
        settings.upstreams=upstreams;
        self.advance_epoch(&mut settings);
    }

    pub(crate) fn plain_tunnel_dns(&self) -> Vec<String> {
        self.inner.settings.read().unwrap().rules.plain_tunnel_dns()
    }

    /// Configuration counts for diagnostics. The live matcher and rule text
    /// stay private to the forwarder.
    pub fn company_dns_rules_status(&self) -> CompanyDnsRulesStatus {
        self.inner.settings.read().unwrap().rules.company_rules.as_ref()
            .map_or_else(CompanyDnsRulesStatus::default, |rules| rules.status)
    }

    /// Loaded binding, not the engine's intended interface name. Used only by
    /// the on-demand check, including detecting interface-index replacement.
    pub fn bound_tunnel_interface(&self) -> Option<String> {
        let settings = self.inner.settings.read().unwrap();
        if !settings.enabled { return None; }
        let name = settings.upstreams.tunnel_if.as_ref()?;
        let binding = settings.tunnel_binding.as_ref()?;
        (InterfaceBinding::new(name).as_ref() == Some(binding)).then(|| name.clone())
    }

    /// Capture the live binding and policies on demand. The resulting jobs
    /// never enter the normal resolver, install routes, or record DNS health.
    pub(crate) fn dns_check_jobs(&self, own_tunnel: bool) -> Vec<crate::network_check::DnsJob> {
        use crate::network_check::{dns_job, DnsJob, Item};
        let (epoch, rules, upstreams, physical, tunnel, domains) = {
            let settings = self.inner.settings.read().unwrap();
            if !settings.enabled { return Vec::new(); }
            (settings.epoch, settings.rules.clone(), settings.upstreams.clone(), settings.physical_binding.clone(),
                settings.tunnel_binding.clone(), settings.tunnel_domains.clone())
        };
        let port = self.inner.upstream_port;
        let mut jobs = Vec::<DnsJob>::new();
        if own_tunnel {
            let tunnel_job = |name, policy| {
                let inner = self.inner.clone();
                let tunnel = tunnel.clone();
                let servers = upstreams.tunnel.clone();
                let upstream_is_physical = upstreams.tunnel_if == upstreams.physical_if;
                // Probe sockets close when the check ends. Live DoH reuse and
                // its generation remain owned by the normal query path.
                let https = crate::rule_dns::HttpsPool::default();
                https.reset(epoch);
                dns_job(name, policy, epoch, move |endpoint, query, deadline| {
                    if !inner.current(epoch, None) || upstream_is_physical { return None; }
                    tunnel_dns_query(endpoint, query, tunnel.as_ref()?, &servers, port, deadline, &https, epoch).ok()
                })
            };
            if let Some(policy) = &rules.tunnel_policy {
                jobs.push(tunnel_job("自建连接".to_owned(), policy.clone()));
            }
            if let Some(sites) = &rules.protected {
                jobs.extend(sites.dns_policies().map(|(index, policy)|
                    tunnel_job(format!("出口保护规则 {}", index + 1), policy)));
            }
            if let Some(company) = &rules.company_rules {
                let inner = self.inner.clone();
                let status = company.status;
                // Suffix and exact-name rules have known matching names.
                // Regex and site-list matching use the same live matcher.
                let selected = rules.uses_company_dns("checkup", &domains)
                    && company.matcher.suffixes.iter().chain(&company.matcher.fulls)
                        .all(|name| rules.uses_company_dns(name, &domains));
                let binding = tunnel.clone().filter(|_| upstreams.tunnel_if != upstreams.physical_if);
                let servers = upstreams.tunnel.clone();
                jobs.push(Box::new(move || {
                    let Some(query) = crate::network_check::dns_test_query() else {
                        return Item::new("dns.company", "走公司 DNS 的网站", false, "未能准备 DNS 探测").info();
                    };
                    let reachable = binding.as_ref().is_some_and(|binding| inner.current(epoch, None)
                        && check_bound_dns(&query, &servers, binding, port, Instant::now() + Duration::from_millis(800)).is_some());
                    let name = "走公司 DNS 的网站";
                    if !selected {
                        Item::new("dns.company", name, false, "本机规则的 DNS 路径未通过核对")
                    } else if !reachable {
                        Item::new("dns.company", name, false, "规则已加载，公司 DNS 未在隧道内应答")
                    } else if status.site_lists_pending {
                        Item::new("dns.company", name, false, "公司 DNS 经隧道应答，网站清单就绪后恢复分流").warn()
                    } else {
                        Item::new("dns.company", name, true, format!("已加载 {} 条规则，公司 DNS 经隧道应答", status.rule_count))
                    }
                }));
            }
        }
        if let Some(proxy) = self.inner.proxy.read().unwrap().clone() {
            jobs.extend(proxy.table().dns_policies().map(|(index, policy)| {
                let inner = self.inner.clone();
                let proxy = proxy.clone();
                let upstreams = upstreams.clone();
                let rules = rules.clone();
                let physical = physical.clone();
                let tunnel = tunnel.clone();
                let live_policy = policy.clone();
                dns_job(format!("分流代理 {}", index + 1), policy, epoch, move |endpoint, query, deadline| {
                    if !inner.current(epoch, None) { return None; }
                    proxy.query_dns_resolving(index, &live_policy, endpoint, query, deadline, |host| {
                        let bootstrap = address_query(host)?;
                        let local = rules.is_direct_server(host)
                            || (rules.direct_name(host).is_some() && !rules.protects_name(host) && !rules.has_ip_exceptions());
                        let (servers, binding) = if local {
                            (&upstreams.local, physical.as_ref()?)
                        } else {
                            (&upstreams.tunnel, tunnel.as_ref()?)
                        };
                        let answer = check_bound_dns(&bootstrap, servers, binding, port, deadline)?;
                        let table = proxy.table();
                        answer_addresses(&answer, &bootstrap)?.into_iter()
                            .find(|ip| crate::direct_routes::ordinary_unicast(*ip) && !crate::split_proxy::is_fake(*ip)
                                && table.route_ip(*ip).is_none()).map(|ip| ip.to_string())
                    }).ok()
                })
            }));
        }
        jobs
    }

    pub fn epoch(&self) -> u64 { self.inner.settings.read().unwrap().epoch }

    pub fn is_current(&self, epoch: u64) -> bool {
        self.inner.settings.read().unwrap().epoch == epoch
    }

    pub fn name_for(&self, ip: Ipv4Addr) -> Option<String> {
        if crate::split_proxy::is_fake(ip) {
            return self.inner.proxy.read().unwrap().as_ref().and_then(|p| p.name_for(ip));
        }
        self.inner.names.lock().unwrap().get(&ip).and_then(|recent| recent.rsplit('\0').next()).map(str::to_owned)
    }

    pub(crate) fn register_reroute(&self, has_tunnel: bool) -> crate::reroute::Registration {
        let intent = Arc::downgrade(&self.inner);
        let tunnel = intent.clone();
        let proxy = intent.clone();
        let relay = intent.clone();
        crate::reroute::register(Arc::new(crate::reroute::Policy {
            intent: Box::new(move |ip| intent.upgrade().map_or_else(Default::default, |inner| inner.reroute_intent(ip))),
            tunnel_if: Box::new(move || has_tunnel.then(|| tunnel.upgrade()?.reroute_tunnel()).flatten()),
            exempt_pids: Box::new(move || proxy.upgrade().and_then(|inner| inner.proxy.read().unwrap().clone())
                .map_or_else(Vec::new, |routing| routing.local_proxy_pids())),
            relay_connections: Box::new(move || relay.upgrade().and_then(|inner| inner.proxy.read().unwrap().clone())
                .map_or_else(Default::default, |routing| routing.relay_connections())),
        }))
    }

    /// Listens on UDP and TCP; Err when the port is taken.
    pub fn start(&self) -> io::Result<()> {
        use std::os::fd::AsRawFd;
        let mut listening = self.listening.lock().unwrap();
        self.stop_locked(&mut listening);
        let udp: UdpSocket = listener(Type::DGRAM, self.listen)?.into();
        let tcp: TcpListener = listener(Type::STREAM, self.listen)?.into();
        udp.set_nonblocking(true)?;
        tcp.set_nonblocking(true)?;
        let (read_end, write_end) = crate::child_io::pipe()?;
        let inner = Arc::clone(&self.inner);
        let replies = Arc::new(Replies {
            active: std::sync::atomic::AtomicBool::new(true),
            udp: Mutex::new(Some(udp.try_clone()?)),
        });
        let send_gate = Arc::clone(&replies);
        // One thread waits on both sockets and the stop pipe; a wake-up
        // drains every datagram and connection that is ready.
        let thread = std::thread::Builder::new().name("ac-dns".into()).stack_size(WORKER_STACK).spawn(move || {
            let mut buffer = [0u8; 4096];
            while send_gate.active.load(Ordering::Acquire) {
                let mut polled = [
                    libc::pollfd { fd: udp.as_raw_fd(), events: libc::POLLIN, revents: 0 },
                    libc::pollfd { fd: tcp.as_raw_fd(), events: libc::POLLIN, revents: 0 },
                    libc::pollfd { fd: read_end.as_raw_fd(), events: libc::POLLIN, revents: 0 },
                ];
                if unsafe { libc::poll(polled.as_mut_ptr(), 3, -1) } < 0 {
                    if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return;
                }
                if polled[2].revents != 0 {
                    return; // stop: the sockets close as this thread ends
                }
                while send_gate.active.load(Ordering::Acquire) {
                    let Ok((n, from)) = udp.recv_from(&mut buffer) else { break };
                    if n == 0 {
                        continue;
                    }
                    let query = buffer[..n].to_vec();
                    let reply = Arc::clone(&send_gate);
                    inner.spawn(move |inner| {
                        if let Some(answer) = inner.resolve_in_session(&query, Some(&reply.active)) {
                            reply.send(&answer, from);
                        }
                    });
                }
                while send_gate.active.load(Ordering::Acquire) {
                    let Ok((mut client, _)) = crate::child_io::accept(&tcp) else { break };
                    #[cfg(any(target_os = "macos", target_os = "ios"))]
                    let _ = socket2::SockRef::from(&client).set_nosigpipe(true);
                    let _ = client.set_nonblocking(false);
                    let _ = client.set_read_timeout(Some(Duration::from_secs(5)));
                    let _ = client.set_write_timeout(Some(Duration::from_secs(5)));
                    let session = Arc::clone(&send_gate);
                    inner.spawn(move |inner| {
                        if let Some(query) = read_framed_until(&mut client, Instant::now()+Duration::from_secs(5)) {
                            if let Some(answer) = inner.resolve_in_session(&query, Some(&session.active)) {
                                if session.active.load(Ordering::Acquire) {
                                    let _ = write_framed_until(&mut client, &answer, Instant::now()+Duration::from_secs(5));
                                }
                            }
                        }
                    });
                }
            }
        })?;
        self.inner.settings.write().unwrap().enabled = true;
        *listening = Some(Listening { wake: write_end, thread, replies });
        Ok(())
    }

    /// Stops listening and frees the port before returning. Queries
    /// already resolving may finish, but cannot send via the closed listener
    /// or enter a later listener session. Never waits for engine callbacks.
    pub fn stop(&self) {
        self.stop_locked(&mut self.listening.lock().unwrap());
    }

    fn stop_locked(&self, listening: &mut Option<Listening>) {
        use std::os::fd::AsRawFd;
        if let Some(listening) = listening.as_ref() { listening.replies.close(); }
        {
            let mut settings = self.inner.settings.write().unwrap();
            self.advance_epoch(&mut settings);
            settings.enabled = false;
        }
        *self.inner.acknowledged.lock().unwrap() = HashMap::new();
        *self.inner.names.lock().unwrap() = HashMap::new();
        let Some(listening) = listening.take() else { return };
        unsafe { libc::write(listening.wake.as_raw_fd(), [1u8].as_ptr() as *const libc::c_void, 1) };
        let _ = listening.thread.join();
        drop(listening.wake);
        drop(listening.replies);
        crate::child_io::after_close();
    }
}

impl Drop for Forwarder {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn remembered_names_keep_proxy_intent_for_a_shared_real_address() {
        let ip = Ipv4Addr::new(192, 0, 2, 7);
        let forwarder = Forwarder::new(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0), 53,
            Duration::from_millis(10), Vec::new(),
            Upstreams { tunnel: Vec::new(), local: Vec::new(), physical_if: None, tunnel_if: None }, None);
        forwarder.inner().remember(&[ip], "proxied.example");
        forwarder.inner().remember(&[ip], "other.example");
        assert_eq!(forwarder.name_for(ip).as_deref(), Some("other.example"));
        assert!(!forwarder.inner().reroute_intent(ip).relay);

        let table = crate::split_proxy::Table::parse(&[
            "proxy:0 socks5 127.0.0.1 1080", "via:0:full:proxied.example",
        ]);
        forwarder.set_proxy(Some(crate::split_proxy::Routing::new(table)));
        assert!(forwarder.inner().reroute_intent(ip).relay);

        forwarder.inner().remember(&[ip], "proxied.example");
        assert_eq!(forwarder.name_for(ip).as_deref(), Some("proxied.example"));
        for name in ["one.example", "two.example", "three.example", "four.example"] {
            forwarder.inner().remember(&[ip], name);
        }
        assert!(!forwarder.inner().reroute_intent(ip).relay, "four recent names per address");
    }
    use super::*;
    use std::sync::mpsc;
    static GATEWAY_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn loopback_interface() -> &'static str {
        if cfg!(target_os = "macos") { "lo0" } else { "lo" }
    }

    #[test]
    fn the_first_answer_after_a_failure_refreshes_the_system_cache_once() {
        let start = Instant::now();
        let mut flush = RecoveryFlush::default();
        assert!(!flush.on_outcome(RecoveryPath::Tunnel, true, start), "no failure, nothing to refresh");
        assert!(!flush.on_outcome(RecoveryPath::Tunnel, false, start));
        assert!(!flush.on_outcome(RecoveryPath::Local, true, start), "another path succeeding must not clear tunnel failure");
        assert!(flush.on_outcome(RecoveryPath::Tunnel, true, start), "first answer after a failure");
        assert!(!flush.on_outcome(RecoveryPath::Tunnel, true, start), "only once");
        assert!(!flush.on_outcome(RecoveryPath::Tunnel, false, start + Duration::from_secs(5)));
        assert!(!flush.on_outcome(RecoveryPath::Tunnel, true, start + Duration::from_secs(10)), "spaced by 30 seconds");
        assert!(flush.on_outcome(RecoveryPath::Tunnel, true, start + Duration::from_secs(31)), "the earlier failure still counts");
        assert!(!flush.on_outcome(RecoveryPath::Tunnel, true, start + Duration::from_secs(70)));
    }

    #[test]
    fn custom_dns_failure_and_epoch_change_return_no_answer_instead_of_servfail() {
        // 1. Tunnel custom DoH failing in the current epoch returns None (never
        //    a synthesized SERVFAIL that mDNSResponder negatively caches),
        //    records the failure notice, and marks RecoveryPath::Tunnel failed.
        let bootstrap = UdpSocket::bind("127.0.0.1:0").unwrap();
        let bootstrap_port = bootstrap.local_addr().unwrap().port();
        let bootstrap_worker = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            if let Ok((n, peer)) = bootstrap.recv_from(&mut buf) {
                let mut nx = empty_answer(&buf[..n]).unwrap();
                nx[3] |= 3; // NXDOMAIN on DoH host bootstrap -> fast custom DNS failure
                let _ = bootstrap.send_to(&nx, peer);
            }
        });
        let fwd = Forwarder::new(
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
            bootstrap_port,
            Duration::from_millis(200),
            vec![r#"tunneldns:{"dns":{"primary":"https://doh.example/dns-query","doh":true}}"#.into()],
            Upstreams {
                tunnel: vec!["127.0.0.1".into()],
                local: vec![],
                physical_if: None,
                tunnel_if: Some(loopback_interface().into()),
            },
            None,
        );
        assert!(fwd.inner().resolve(&query("api.example", TYPE_A, 10)).is_none(),
            "custom DNS failure must not synthesize SERVFAIL");
        bootstrap_worker.join().unwrap();
        assert!(fwd.inner().recent_dns_notice().unwrap().contains("自定义 DNS 未返回有效应答"));
        assert_ne!(fwd.inner().recovery.lock().unwrap().failed & (RecoveryPath::Tunnel as u8), 0);

        // 2. An in-flight custom DNS query crossing an epoch change returns None
        //    and does not record a failure or touch RecoveryFlush.
        let hold = UdpSocket::bind("127.0.0.1:0").unwrap();
        let hold_port = hold.local_addr().unwrap().port();
        let (seen_tx, seen_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let hold_worker = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (n, peer) = hold.recv_from(&mut buf).unwrap();
            seen_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            let mut nx = empty_answer(&buf[..n]).unwrap();
            nx[3] |= 3;
            let _ = hold.send_to(&nx, peer);
        });
        let stale_fwd = Forwarder::new(
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
            hold_port,
            Duration::from_millis(500),
            vec![r#"tunneldns:{"dns":{"primary":"https://doh.example/dns-query","doh":true}}"#.into()],
            Upstreams {
                tunnel: vec!["127.0.0.1".into()],
                local: vec![],
                physical_if: None,
                tunnel_if: Some(loopback_interface().into()),
            },
            None,
        );
        let inner = stale_fwd.inner().clone();
        let pending = std::thread::spawn(move || inner.resolve(&query("api.example", TYPE_A, 11)));
        seen_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        stale_fwd.set_upstreams(Upstreams {
            tunnel: vec!["127.0.0.1".into()],
            local: vec![],
            physical_if: None,
            tunnel_if: Some(loopback_interface().into()),
        });
        release_tx.send(()).unwrap();
        assert!(pending.join().unwrap().is_none(), "stale custom DNS query must return None");
        hold_worker.join().unwrap();
        assert!(stale_fwd.inner().recent_dns_notice().is_none(), "stale query must not record a notice");
        assert_eq!(stale_fwd.inner().recovery.lock().unwrap().failed, 0, "stale query must not arm recovery");

        // 3. Proxy custom DNS failure also returns None and marks RecoveryPath::Proxy.
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_port = proxy.local_addr().unwrap().port();
        let proxy_worker = std::thread::spawn(move || {
            let _ = proxy.accept(); // drop immediately -> fast connection failure
        });
        let routing = crate::split_proxy::Routing::new(crate::split_proxy::Table::parse(&[
            format!("proxy:0 socks5 127.0.0.1 {proxy_port}"),
            r#"proxydns:0 {"primary":"203.0.113.53"}"#.into(),
            "via:0:full:proxied.example".into(),
        ]));
        let proxy_fwd = Forwarder::new(
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
            53,
            Duration::from_millis(200),
            vec![],
            Upstreams {
                tunnel: vec![],
                local: vec![],
                physical_if: None,
                tunnel_if: Some(loopback_interface().into()),
            },
            None,
        );
        proxy_fwd.set_proxy(Some(routing));
        assert!(proxy_fwd.inner().resolve(&query("proxied.example", TYPE_A, 12)).is_none(),
            "proxy custom DNS failure must not synthesize SERVFAIL");
        proxy_worker.join().unwrap();
        assert!(proxy_fwd.inner().recent_dns_notice().unwrap().contains("代理 DNS 未返回有效应答"));
        assert_ne!(proxy_fwd.inner().recovery.lock().unwrap().failed & (RecoveryPath::Proxy as u8), 0);
    }

    #[test]
    fn recovery_flush_ignores_ptr_aaaa_and_counts_upstream_servfail_as_failure() {
        let (local_port, _) = fake_udp([192, 0, 2, 10], false);
        let tunnel = UdpSocket::bind("127.0.0.1:0").unwrap();
        let tunnel_port = tunnel.local_addr().unwrap().port();
        let tunnel_worker = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            // 1. PTR query: intentionally ignored (timeout -> unanswered)
            let _ = tunnel.recv_from(&mut buf);
            // 2. First A query: upstream returns SERVFAIL (rcode = 2)
            let (n, peer) = tunnel.recv_from(&mut buf).unwrap();
            let mut servfail = empty_answer(&buf[..n]).unwrap();
            servfail[3] |= 2;
            let _ = tunnel.send_to(&servfail, peer);
            // 3. Second A query: upstream recovers with NOERROR + A record
            let (n, peer) = tunnel.recv_from(&mut buf).unwrap();
            let _ = tunnel.send_to(&answer(&buf[..n], [198, 51, 100, 20], false), peer);
        });
        let fwd = Forwarder::new(
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
            53,
            Duration::from_millis(120),
            vec!["direct.example".into()],
            Upstreams {
                tunnel: vec![format!("127.0.0.1:{tunnel_port}")],
                local: vec![format!("127.0.0.1:{local_port}")],
                physical_if: None,
                tunnel_if: Some(loopback_interface().into()),
            },
            None,
        );
        // Unanswered PTR must not arm RecoveryFlush.
        const TYPE_PTR: u16 = 12;
        assert!(fwd.inner().resolve(&query("1.0.0.127.in-addr.arpa", TYPE_PTR, 20)).is_none());
        assert_eq!(fwd.inner().recovery.lock().unwrap().failed, 0, "PTR timeout must not arm recovery");

        // Upstream SERVFAIL on TYPE_A must arm RecoveryPath::Tunnel (not count as answered).
        let sf = fwd.inner().resolve(&query("vpn.example", TYPE_A, 21)).unwrap();
        assert_eq!(sf[3] & 0x0f, 2);
        assert_eq!(fwd.inner().recovery.lock().unwrap().failed, RecoveryPath::Tunnel as u8);
        assert!(fwd.inner().recovery.lock().unwrap().last.is_none());

        // Synthetic AAAA reply must not clear the tunnel failure or spend the cooldown.
        assert!(fwd.inner().resolve(&query("vpn.example", TYPE_AAAA, 22)).is_some());
        assert_eq!(fwd.inner().recovery.lock().unwrap().failed, RecoveryPath::Tunnel as u8);
        assert!(fwd.inner().recovery.lock().unwrap().last.is_none());

        // A healthy direct lookup on the local path must not clear the tunnel failure.
        assert!(fwd.inner().resolve(&query("direct.example", TYPE_A, 23)).is_some());
        assert_eq!(fwd.inner().recovery.lock().unwrap().failed, RecoveryPath::Tunnel as u8);
        assert!(fwd.inner().recovery.lock().unwrap().last.is_none());

        // The first valid tunnel A reply clears the failure and triggers the recovery flush.
        let ok = fwd.inner().resolve(&query("vpn.example", TYPE_A, 24)).unwrap();
        assert_eq!(ipv4_answers(&ok), vec![Ipv4Addr::new(198, 51, 100, 20)]);
        assert_eq!(fwd.inner().recovery.lock().unwrap().failed, 0);
        assert!(fwd.inner().recovery.lock().unwrap().last.is_some());
        tunnel_worker.join().unwrap();
    }

    #[test]
    fn every_settings_change_keeps_the_doh_pool_on_the_current_epoch() {
        // 2026-12-04: set_proxy moved the epoch without the pool, so every
        // custom DNS (DoH) query failed before connecting and protected
        // names stayed unresolvable after exit protection was turned on.
        let forwarder = Forwarder::new("127.0.0.1:0".parse().unwrap(), 53, Duration::from_millis(700), vec![],
            Upstreams { tunnel: vec!["127.0.0.1:53".into()], local: vec![], physical_if: None, tunnel_if: None }, None);
        let aligned = |forwarder: &Forwarder| {
            let inner = forwarder.inner();
            assert_eq!(inner.tunnel_https.epoch(), inner.settings.read().unwrap().epoch);
        };
        aligned(&forwarder);
        forwarder.set_rules(&["direct.example".into()]);
        aligned(&forwarder);
        let table = crate::split_proxy::Table::parse(&[
            "proxy:0 socks5 127.0.0.1 1080", "via:0:full:proxied.example",
        ]);
        forwarder.set_proxy(Some(crate::split_proxy::Routing::new(table)));
        aligned(&forwarder);
        forwarder.set_proxy(None);
        aligned(&forwarder);
        forwarder.set_upstreams(Upstreams { tunnel: vec!["127.0.0.1:53".into()], local: vec![], physical_if: None, tunnel_if: None });
        aligned(&forwarder);
    }

    #[test]
    fn checkup_queries_the_configured_proxy_without_allocating_a_site_address() {
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = proxy.local_addr().unwrap().port();
        proxy.set_nonblocking(true).unwrap();
        let worker = std::thread::spawn(move || {
            let limit = Instant::now() + Duration::from_secs(2);
            let mut stream = loop {
                match proxy.accept() {
                    Ok((stream, _)) => break stream,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < limit =>
                        std::thread::sleep(Duration::from_millis(1)),
                    Err(error) => panic!("missing proxy handshake: {error}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut hello = [0; 3];
            stream.read_exact(&mut hello).unwrap();
            assert_eq!(hello, [5, 1, 0]);
            stream.write_all(&[5, 0]).unwrap();
            let mut connect = [0; 10];
            stream.read_exact(&mut connect).unwrap();
            assert_eq!(connect, [5, 1, 0, 1, 203, 0, 113, 53, 0, 53]);
            stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
            let query = read_framed(&mut stream).unwrap();
            assert_eq!(question(&query).unwrap().name, "example.com");
            write_framed(&mut stream, &answer(&query, [192, 0, 2, 62], false)).unwrap();
        });
        let rules = [
            format!("proxy:0 socks5 127.0.0.1 {port}"),
            r#"proxydns:0 {"primary":"203.0.113.53"}"#.into(),
            "via:0:full:site.example".into(),
        ];
        let proxy = crate::split_proxy::Routing::new(crate::split_proxy::Table::parse(&rules));
        let forwarder = Forwarder::new("127.0.0.1:0".parse().unwrap(), 53, Duration::from_millis(700),
                                      vec![], Upstreams { tunnel: vec![], local: vec![], physical_if: None, tunnel_if: None }, None);
        forwarder.set_proxy(Some(proxy.clone()));
        let rows = crate::network_check::run_dns(forwarder.dns_check_jobs(false));
        worker.join().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].id, "dns.custom");
        assert!(rows[0].passed);
        assert!(!proxy.knows("example.com"));
    }

    #[test]
    fn a_proxy_dns_negative_reply_falls_back_only_to_the_selected_target() {
        use crate::split_proxy::{Routing, Table, Target};
        #[derive(Clone, Copy, PartialEq)]
        enum Expected { Negative, Tunnel, Proxy, Custom }
        for (config, company, expected) in [
            ("", true, Expected::Negative),
            (r#","companyFallback":true"#, true, Expected::Tunnel),
            (r#","fallback":{"target":"tunnel"}"#, false, Expected::Negative),
            (r#","fallback":{"target":"routeDefault"}"#, true, Expected::Proxy),
            (r#","fallback":{"target":"custom","server":"203.0.113.54"}"#, true, Expected::Custom),
        ] {
            let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
            let proxy_port = proxy.local_addr().unwrap().port();
            proxy.set_nonblocking(true).unwrap();
            let worker = std::thread::spawn(move || {
                let serve = |server_suffix, custom| {
                    let start = Instant::now();
                    let mut stream = loop {
                        match proxy.accept() {
                            Ok((stream, _)) => break stream,
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock && start.elapsed() < Duration::from_secs(3) =>
                                std::thread::sleep(Duration::from_millis(1)),
                            Err(e) => panic!("missing DNS query: {e}"),
                        }
                    };
                    stream.set_nonblocking(false).unwrap();
                    stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                    let mut hello = [0; 3];
                    stream.read_exact(&mut hello).unwrap();
                    assert_eq!(hello, [5, 1, 0]);
                    stream.write_all(&[5, 0]).unwrap();
                    let mut connect = [0; 10];
                    stream.read_exact(&mut connect).unwrap();
                    assert_eq!(connect, [5, 1, 0, 1, 203, 0, 113, server_suffix, 0, 53]);
                    stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
                    let query = read_framed(&mut stream).unwrap();
                    assert_eq!(question(&query).unwrap().name, "site.example");
                    let reply = if custom {
                        answer(&query, [192, 0, 2, 62], false)
                    } else {
                        let mut negative = empty_answer(&query).unwrap();
                        negative[3] |= 3;
                        negative
                    };
                    write_framed(&mut stream, &reply).unwrap();
                };
                serve(53, false);
                if expected == Expected::Custom { serve(54, true); }
            });
            let (port, seen) = fake_udp([192, 0, 2, 31], false);
            let rules = [
                format!("proxy:0 socks5 127.0.0.1 {proxy_port}"),
                format!("proxydns:0 {{\"primary\":\"203.0.113.53\"{config}}}"),
                "via:0:full:site.example".to_owned(),
            ];
            let routing = Routing::new(Table::parse(&rules));
            let fwd = Forwarder::new("127.0.0.1:0".parse().unwrap(), 53, Duration::from_millis(700), vec![],
                Upstreams { tunnel: vec![format!("127.0.0.1:{port}")], local: vec![],
                    physical_if: (!company).then(|| loopback_interface().into()), tunnel_if: Some(loopback_interface().into()) }, None);
            fwd.set_proxy(Some(routing.clone()));
            let reply = fwd.inner().resolve(&query("site.example", TYPE_A, 3)).unwrap();
            worker.join().unwrap();
            let health = serde_json::to_value(fwd.inner().dns_health(Some(&routing), company)).unwrap();
            assert_eq!(health[0]["route"], "proxy:0");
            assert_eq!(health[0]["protocol"], "plain");
            assert_eq!(health[0]["primaryOk"], 1, "NXDOMAIN is a valid DNS reply");
            assert_eq!(health[0]["fallbackUsed"], usize::from(!config.is_empty()));
            assert_eq!(health[0]["allFailing"], false);
            let wire = health.to_string();
            for private in ["site.example", "203.0.113.53", "203.0.113.54"] {
                assert!(!wire.contains(private));
            }
            if expected != Expected::Negative {
                let fake = ipv4_answers(&reply)[0];
                let target = routing.target(fake).unwrap();
                let dial = match expected {
                    Expected::Tunnel => Target::Ip(Ipv4Addr::new(192, 0, 2, 31)),
                    Expected::Custom => Target::Ip(Ipv4Addr::new(192, 0, 2, 62)),
                    Expected::Proxy => Target::Name("site.example".into()),
                    Expected::Negative => unreachable!(),
                };
                assert_eq!(*target.dial_target(), dial);
                assert_eq!(target.target, Target::Name("site.example".into()));
                routing.set_table(Table::parse(&rules[..1]));
                assert!(routing.target(fake).is_err());
            } else {
                assert_eq!(reply[3] & 15, 3);
            }
            assert_eq!(seen.load(Ordering::Acquire), usize::from(expected == Expected::Tunnel));
        }
    }

    #[test]
    fn gateway_and_manual_private_suffixes_keep_the_company_dns() {
        let (port, seen) = fake_udp([192, 0, 2, 31], false);
        let lines = vec![r#"tunneldns:{"dns":{"primary":"203.0.113.53"},"companyDomains":["manual.example"]}"#.into()];
        let upstreams = Upstreams { tunnel: vec![format!("127.0.0.1:{port}")], local: vec![],
            physical_if: None, tunnel_if: Some(loopback_interface().into()) };
        let fwd = Forwarder::new("127.0.0.1:0".parse().unwrap(), 53, Duration::from_millis(700), lines, upstreams.clone(), None);
        fwd.update_upstreams(upstreams, None, false, &["gateway.example".into()]);
        for name in ["host.gateway.example", "host.manual.example", "single"] {
            let answer = fwd.inner().resolve(&query(name, TYPE_A, 7)).unwrap();
            assert_eq!(ipv4_answers(&answer), [Ipv4Addr::new(192, 0, 2, 31)]);
        }
        assert_eq!(seen.load(Ordering::Acquire), 3);
    }

    #[test]
    fn company_dns_rules_reach_the_bound_tunnel_resolver() {
        let (port, seen) = fake_udp([192, 0, 2, 31], false);
        let lines = vec![r#"tunneldns:{"dns":{"primary":"203.0.113.53"},
            "rules":["full:host.example","domain:intranet","s0.example","geosite:sample"],
            "expandedSites":"keyword:private"}"#.into()];
        let upstreams = Upstreams { tunnel: vec![format!("127.0.0.1:{port}")], local: vec![],
            physical_if: None, tunnel_if: Some(loopback_interface().into()) };
        let fwd = Forwarder::new("127.0.0.1:0".parse().unwrap(), 53, Duration::from_millis(700), lines, upstreams, None);
        assert_eq!(fwd.company_dns_rules_status(), CompanyDnsRulesStatus { rule_count: 4, site_lists_pending: false });
        for name in ["host.example", "nested.intranet", "www.s0.example", "a.private.example"] {
            let reply = fwd.inner().resolve(&query(name, TYPE_A, 1)).unwrap();
            assert_eq!(ipv4_answers(&reply), [Ipv4Addr::new(192, 0, 2, 31)], "{name}");
        }
        assert_eq!(seen.load(Ordering::Acquire), 4);
        fwd.set_rules(&[r#"tunneldns:{"dns":{"primary":"203.0.113.53"},"rules":["geosite:sample"]}"#.into()]);
        assert_eq!(fwd.company_dns_rules_status(), CompanyDnsRulesStatus { rule_count: 1, site_lists_pending: true });
    }

    #[test]
    fn company_dns_rules_match_names_and_keep_gateway_suffixes() {
        let rules = SplitRules::new(&[r#"tunneldns:{"dns":{"primary":"203.0.113.53"},
            "rules":["team.example","full:one.example","keyword:private","regexp:^svc[0-9]{2}\\.example$","geosite:sample"],
            "expandedSites":"full:from-list.example\nipcidr:192.0.2.0/24"}"#]);
        let gateway = ["gateway.example".into()];
        for query in ["host.gateway.example", "single", "host.team.example", "one.example", "a.private.test",
                      "svc23.example", "from-list.example"] {
            assert!(rules.uses_company_dns(query, &gateway), "{query}");
        }
        for query in ["notteam.example", "sub.one.example", "svc2.example", "public.example", "192.0.2.4"] {
            assert!(!rules.uses_company_dns(query, &gateway), "{query}");
        }
        let pending = SplitRules::new(&[r#"tunneldns:{"dns":{"primary":"203.0.113.53"},"rules":["geosite:sample"]}"#]);
        assert!(pending.uses_company_dns("potentially-private.example", &[]));
        assert!(pending.tunnel_policy.is_some(), "the DNS policy is retained for when the list arrives");
    }

    #[test]
    fn silent_primary_does_not_consume_the_clients_deadline() {
        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        let primary = silent.local_addr().unwrap();
        let _silent_tcp = TcpListener::bind(primary).unwrap();
        let (port, _) = fake_udp([192, 0, 2, 5], false);
        let servers = vec![primary.to_string(), format!("127.0.0.1:{port}")];
        let q = query("intranet.example", TYPE_A, 13);
        let forwarder = Forwarder::new("127.0.0.1:0".parse().unwrap(), 53, Duration::from_secs(1),
            vec![], Upstreams { tunnel: servers, local: vec![], physical_if: None,
                tunnel_if: Some(loopback_interface().into()) }, None);
        let start = Instant::now();
        let result = forwarder.inner().resolve(&q).unwrap();
        assert_eq!(ipv4_answers(&result), vec![Ipv4Addr::new(192, 0, 2, 5)]);
        assert!(start.elapsed() < Duration::from_millis(1500), "backup answered too late");
        let mut buf = [0; 512];
        silent.set_nonblocking(true).unwrap();
        assert!(silent.recv(&mut buf).is_ok());
        assert!(forwarder.inner().resolve(&q).is_some());
        assert_eq!(silent.recv(&mut buf).unwrap_err().kind(), io::ErrorKind::WouldBlock);
    }

    #[test]
    fn complete_negative_answer_does_not_switch_dns_views_or_servers() {
        let primary = UdpSocket::bind("127.0.0.1:0").unwrap();
        primary.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let addr = primary.local_addr().unwrap().to_string();
        let (backup, seen) = fake_udp([192, 0, 2, 8], false);
        let worker = std::thread::spawn(move || {
            let mut buf = [0; 512];
            let (len, peer) = primary.recv_from(&mut buf).unwrap();
            let mut negative = empty_answer(&buf[..len]).unwrap();
            negative[3] |= 3;
            primary.send_to(&negative, peer).unwrap();
        });
        let servers = vec![addr, format!("127.0.0.1:{backup}")];
        let reply = exchange(&query("missing.example", TYPE_A, 14), &servers, 53,
            Some(loopback_interface()), Duration::from_secs(1)).unwrap();
        assert_eq!(reply[3] & 15, 3);
        assert_eq!(seen.load(Ordering::SeqCst), 0);
        worker.join().unwrap();
    }

    #[test]
    fn vpn_dns_notice_distinguishes_missing_upstream_and_negative_answer() {
        let query = query("intranet.example", TYPE_A, 901);
        let up = Upstreams { tunnel: vec![], local: vec![], physical_if: None, tunnel_if: None };
        let forwarder = Forwarder::new("127.0.0.1:0".parse().unwrap(), 53,
            Duration::from_millis(50), vec![], up.clone(), None);
        assert!(forwarder.inner().resolve(&query).is_none());
        assert!(forwarder.inner().recent_dns_notice().unwrap().contains("尚未就绪"));
        let previous = forwarder.epoch();
        forwarder.set_upstreams(up);
        forwarder.inner().record_dns_failure(previous, "old.example", "域名不存在");
        assert!(forwarder.inner().recent_dns_notice().is_none());

        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let port = socket.local_addr().unwrap().port();
        let reply = std::thread::spawn(move || {
            let mut buf = [0; 512];
            let (len, peer) = socket.recv_from(&mut buf).unwrap();
            let mut response = empty_answer(&buf[..len]).unwrap();
            response[3] |= 3;
            socket.send_to(&response, peer).unwrap();
        });
        let forwarder = Forwarder::new("127.0.0.1:0".parse().unwrap(), port,
            Duration::from_millis(500), vec![], Upstreams { tunnel: vec!["127.0.0.1".into()],
                local: vec![], physical_if: None, tunnel_if: Some(loopback_interface().into()) }, None);
        assert_eq!(forwarder.inner().resolve(&query).unwrap()[3] & 15, 3);
        reply.join().unwrap();
        let notice = forwarder.inner().recent_dns_notice().unwrap();
        assert!(notice.contains("intranet.example") && notice.contains("域名不存在"));
        forwarder.inner().recent_failure.lock().unwrap().as_mut().unwrap().observed -= Duration::from_secs(61);
        assert!(forwarder.inner().recent_dns_notice().is_none());
    }

    fn query(name: &str, qtype: u16, id: u16) -> Vec<u8> {
        let mut m = vec![(id >> 8) as u8, id as u8, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            m.push(label.len() as u8);
            m.extend_from_slice(label.as_bytes());
        }
        m.extend_from_slice(&[0, (qtype >> 8) as u8, qtype as u8, 0, 1]);
        m
    }

    fn wire(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in name.split('.').filter(|l| !l.is_empty()) {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    fn param(key: u16, value: &[u8]) -> Vec<u8> {
        let mut p = vec![(key >> 8) as u8, key as u8, (value.len() >> 8) as u8, value.len() as u8];
        p.extend_from_slice(value);
        p
    }

    /// alpn h3,h2 + ipv4hint (two) + ech + ipv6hint, the shape a CDN serves.
    fn hinted_params() -> Vec<u8> {
        let mut v6 = vec![0x20, 0x01, 0x0d, 0xb8];
        v6.extend_from_slice(&[0; 11]);
        v6.push(1);
        [
            param(1, b"\x02h3\x02h2"),
            param(4, &[192, 0, 2, 1, 192, 0, 2, 2]),
            param(5, b"ech-config-bytes"),
            param(6, &v6),
        ]
        .concat()
    }

    /// One resource record: `owner` already in wire form (or a pointer).
    fn rr(owner: &[u8], rtype: u16, ttl: u32, data: &[u8]) -> Vec<u8> {
        let mut r = owner.to_vec();
        r.extend_from_slice(&[(rtype >> 8) as u8, rtype as u8, 0, 1]);
        r.extend_from_slice(&ttl.to_be_bytes());
        r.extend_from_slice(&[(data.len() >> 8) as u8, data.len() as u8]);
        r.extend_from_slice(data);
        r
    }

    fn svcb_data(priority: u16, target: &str, params: &[u8]) -> Vec<u8> {
        [vec![(priority >> 8) as u8, priority as u8], wire(target), params.to_vec()].concat()
    }

    /// `q` answered with `records` in the three sections.
    fn reply(q: &[u8], an: &[Vec<u8>], ns: &[Vec<u8>], ar: &[Vec<u8>]) -> Vec<u8> {
        let mut m = q.to_vec();
        m[2] = 0x81;
        m[3] = 0x80;
        for (i, n) in [an.len(), ns.len(), ar.len()].into_iter().enumerate() {
            m[6 + 2 * i] = 0;
            m[7 + 2 * i] = n as u8;
        }
        for r in an.iter().chain(ns).chain(ar) {
            m.extend_from_slice(r);
        }
        m
    }

    /// Every record as (owner, type, ttl, data with names expanded for
    /// CNAME/SOA, SvcParamKeys for SVCB/HTTPS), section by section.
    fn records(m: &[u8]) -> Vec<(String, u16, u32, String)> {
        let count = |i: usize| (m[i] as usize) << 8 | m[i + 1] as usize;
        let (_, mut at) = read_name(m, 12).unwrap();
        at += 4;
        let mut out = Vec::new();
        for _ in 0..count(6) + count(8) + count(10) {
            let (owner, end) = read_name(m, at).unwrap();
            let rtype = (m[end] as u16) << 8 | m[end + 1] as u16;
            let ttl = u32::from_be_bytes(m[end + 4..end + 8].try_into().unwrap());
            let data = end + 10;
            let stop = data + ((m[end + 8] as usize) << 8 | m[end + 9] as usize);
            let shown = match rtype {
                TYPE_CNAME => read_name(m, data).unwrap().0,
                TYPE_SOA => {
                    let (a, e) = read_name(m, data).unwrap();
                    let (b, e) = read_name(m, e).unwrap();
                    assert_eq!(e + 20, stop);
                    format!("{a} {b} {:?}", &m[e..e + 4])
                }
                TYPE_HTTPS | TYPE_SVCB => {
                    let (target, mut p) = read_name(m, data + 2).unwrap();
                    let mut keys = vec![format!("prio={} target={target}", (m[data] as u16) << 8 | m[data + 1] as u16)];
                    while p < stop {
                        let key = (m[p] as u16) << 8 | m[p + 1] as u16;
                        let len = (m[p + 2] as usize) << 8 | m[p + 3] as usize;
                        keys.push(format!("{key}:{}", String::from_utf8_lossy(&m[p + 4..p + 4 + len])));
                        p += 4 + len;
                    }
                    assert_eq!(p, stop);
                    keys.join(" ")
                }
                _ => format!("{:?}", &m[data..stop]),
            };
            out.push((owner, rtype, ttl, shown));
            at = stop;
        }
        assert_eq!(at, m.len());
        out
    }

    fn answer(q: &[u8], ip: [u8; 4], truncated: bool) -> Vec<u8> {
        if !truncated && question(q).map(|q| q.qtype) == Some(TYPE_HTTPS) {
            return reply(q, &[rr(&[0xC0, 0x0C], TYPE_HTTPS, 300, &svcb_data(1, ".", &hinted_params()))], &[], &[]);
        }
        let mut m = q.to_vec();
        m[2] = 0x81 | if truncated { 0x02 } else { 0 };
        m[3] = 0x80;
        m[6] = 0;
        m[7] = if truncated { 0 } else { 1 };
        if !truncated {
            m.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
            m.extend_from_slice(&ip);
        }
        m
    }

    #[test]
    fn rule_kinds() {
        let r = SplitRules::new(&[
            "domain:siteb.com", "full:only.example.org", "keyword:taobao",
            "regexp:^cdn[0-9]+\\.example\\.net$", "ipcidr:198.51.100.0/24",
            "ipcidr:203.0.113.128/25", "junk:x", "domain:sitea", "SiteA.com", "*.sitea-cdn.com",
            ".siteb.tv", "nodot",
        ]);
        assert_eq!(r.matches("api.siteb.com").as_deref(), Some("siteb.com"));
        assert_eq!(r.matches("only.example.org").as_deref(), Some("only.example.org"));
        assert_eq!(r.matches("x.only.example.org"), None);
        assert_eq!(r.matches("img.taobaocdn.com").as_deref(), Some("taobaocdn.com"));
        assert_eq!(r.matches("cdn12.example.net").as_deref(), Some("example.net"));
        assert_eq!(r.matches("cdnx.example.net"), None);
        assert_eq!(r.matches("music.sitea").as_deref(), Some("sitea"));
        assert_eq!(r.matches("WWW.SITEA.COM.").as_deref(), Some("sitea.com"));
        assert_eq!(r.matches("notsitea.com"), None);
        assert_eq!(r.matches("r1.sitea-cdn.com").as_deref(), Some("sitea-cdn.com"));
        assert_eq!(r.matches("www.siteb.tv").as_deref(), Some("siteb.tv"));
        assert_eq!(r.matches("nodot"), None);
        assert!(r.contains("198.51.100.77".parse().unwrap()));
        assert!(r.contains("203.0.113.200".parse().unwrap()));
        assert!(!r.contains("203.0.113.5".parse().unwrap()));
        assert!(!r.contains("8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn wire_format() {
        let q = query("www.example.com", TYPE_AAAA, 0x1234);
        assert_eq!(question(&q), Some(Question { name: "www.example.com".into(), qtype: TYPE_AAAA }));
        let e = empty_answer(&q).unwrap();
        assert_eq!((e[0], e[1], e[2] & 0x80, e[3] & 0x0F, e[7]), (0x12, 0x34, 0x80, 0, 0));
        let a = answer(&query("x.example", TYPE_A, 7), [203, 0, 113, 9], false);
        assert_eq!(ipv4_answers(&a), vec![Ipv4Addr::new(203, 0, 113, 9)]);
        assert!(is_truncated(&answer(&q, [0; 4], true)));
        assert_eq!(cidr_range("10.1.2.3/8"), Some((0x0A00_0000, 0x0AFF_FFFF)));
        assert_eq!(cidr_range("10.0.0.0/33"), None);
        assert_eq!(site_name("WWW.SiteB.com."), "siteb.com");
        // A pointer loop is cut off, not followed forever.
        let mut bad = q.clone();
        bad[12] = 0xC0;
        bad[13] = 12;
        assert_eq!(question(&bad), None);
    }

    #[test]
    fn exceptions_apply_after_rule_updates_in_the_dns_and_relay_paths() {
        use crate::split_proxy::{Routing, Table};
        let (local, local_seen) = fake_udp([203, 0, 113, 7], false);
        let (tunnel, tunnel_seen) = fake_udp([198, 51, 100, 9], false);
        let forwarder = Forwarder::with_answer_hook(
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0), 53, Duration::from_millis(250),
            vec!["example.test".into()],
            Upstreams { local: vec![format!("127.0.0.1:{local}")], tunnel: vec![format!("127.0.0.1:{tunnel}")],
                physical_if: None, tunnel_if: Some(loopback_interface().into()) },
            None, Some(Box::new(|observation: Observation| {
                if observation.name == "login.example.test" && observation.addresses == ["198.51.100.9".parse::<Ipv4Addr>().unwrap()] {
                    assert!(observation.direct.is_empty());
                }
                true
            })),
        );
        let resolve = |name| ipv4_answers(&forwarder.inner.resolve(&query(name, TYPE_A, 7)).unwrap());
        assert_eq!(resolve("login.example.test"), [Ipv4Addr::new(203, 0, 113, 7)]);
        forwarder.set_parsed_rules(SplitRules::new(&[
            "example.test", "ipcidr:198.51.100.0/24", "except:full:login.example.test",
        ]));
        assert_eq!(resolve("login.example.test"), [Ipv4Addr::new(198, 51, 100, 9)]);
        assert_eq!(resolve("child.login.example.test"), [Ipv4Addr::new(203, 0, 113, 7)]);
        assert_eq!(local_seen.load(Ordering::Acquire), 2);
        let proxy = Routing::new(Table::parse(&[
            "proxy:0 socks5 127.0.0.1 1080", "via:0:example.test", "via:0:except:full:login.example.test",
            "proxy:1 socks5 127.0.0.1 1081", "via:1:full:login.example.test",
        ]));
        forwarder.set_proxy(Some(proxy.clone()));
        let cached = resolve("login.example.test")[0];
        assert_eq!(proxy.proxy_for(cached), Some(1));
        assert!(proxy.target(cached).is_ok());
        proxy.set_table(Table::parse(&[
            "proxy:0 socks5 127.0.0.1 1080", "via:0:example.test", "via:0:except:ipcidr:198.51.100.0/24",
        ]));
        assert_eq!(proxy.proxy_for(cached), None, "an old synthetic answer cannot bypass an IP exception");
        assert_eq!(resolve("login.example.test"), [Ipv4Addr::new(198, 51, 100, 9)]);
        assert_eq!(tunnel_seen.load(Ordering::Acquire), 2);
    }

    #[test]
    fn network_exceptions_cut_only_overlapping_addresses_from_static_routes() {
        let rules = SplitRules::new(&["except:ipcidr:198.51.100.8/29", "except:ipcidr:198.51.100.9/32",
            "except:ipcidr:255.255.255.255/32"]);
        let nets = rules.effective_networks(["198.51.100.0/27", "203.0.113.0/24", "255.255.255.252/30"].into_iter());
        assert_eq!(nets, ["198.51.100.0/29", "198.51.100.16/28", "203.0.113.0/24",
            "255.255.255.252/31", "255.255.255.254/32"]);
    }

    #[test]
    fn protected_dns_strips_ech_and_preserves_other_parameters() {
        let here = [0xC0, 0x0C];
        for kind in [TYPE_HTTPS, TYPE_SVCB] {
            let q = query("site.example", kind, 23);
            let params = [param(0, &[0, 1, 0, 5]), param(1, b"\x02h2"), param(5, b"test-ech")].concat();
            let answer = reply(&q, &[rr(&here, kind, 300, &svcb_data(1, ".", &params))], &[], &[]);
            assert_eq!(sanitize_service_answer(&answer, false, false).unwrap(), answer);
            let stripped = sanitize_service_answer(&answer, false, true).unwrap();
            assert_eq!(records(&stripped)[0].3, "prio=1 target= 0:\0\u{1} 1:\u{2}h2");
        }
    }

    #[test]
    fn ech_rewrite_is_scoped_to_unsigned_protected_names() {
        let mut q=query("secure.example",TYPE_HTTPS,7);
        let rrdata=svcb_data(1,"",&param(5,b"fixture-ech"));
        let record=rr(&[0xc0,12],TYPE_HTTPS,60,&rrdata);
        let response=reply(&q,std::slice::from_ref(&record),&[],&[]);
        assert_eq!(service_reply(&q,response.clone(),false,false),Some(response.clone()));
        assert_ne!(service_reply(&q,response.clone(),false,true),Some(response.clone()));
        let signed=reply(&q,std::slice::from_ref(&record),&[],&[rr(&[0xc0,12],46,60,b"signature")]);
        assert_eq!(service_reply(&q,signed.clone(),false,true),Some(signed));
        let mut authenticated=response.clone();
        authenticated[3]|=0x20;
        assert_eq!(service_reply(&q,authenticated.clone(),false,true),Some(authenticated));
        q[11]=1;
        q.extend(rr(&[0],41,0x8000,&[]));
        assert_eq!(service_reply(&q,response.clone(),false,true),Some(response));
    }

    #[test]
    fn service_answers_lose_only_their_addresses() {
        let q = query("www.example.com", TYPE_HTTPS, 9);
        let here = [0xC0u8, 0x0C];
        // The usual shape: hints in the record, an OPT and an A in the
        // additional section.
        let opt = rr(&[0], 41, 0, &[]);
        let a = rr(&here, TYPE_A, 60, &[192, 0, 2, 9]);
        let m = reply(&q, &[rr(&here, TYPE_HTTPS, 300, &svcb_data(1, ".", &hinted_params()))], &[], &[a, opt.clone()]);
        for direct in [false, true] {
            let out = without_addresses(&m, direct).unwrap();
            assert!(out.len() < m.len());
            assert_eq!(&out[..6], &m[..6], "id, flags and question count kept");
            assert_eq!(question(&out), question(&m));
            assert_eq!(
                records(&out),
                vec![
                    ("www.example.com".into(), TYPE_HTTPS, 300, "prio=1 target= 1:\u{2}h3\u{2}h2 5:ech-config-bytes".into()),
                    ("".into(), 41, 0, "[]".into()),
                ]
            );
        }

        // "mandatory" naming a hint loses that key; empty, it goes.
        let params = [param(0, &[0, 1, 0, 4]), param(1, b"\x02h2"), param(4, &[192, 0, 2, 1])].concat();
        let m = reply(&q, &[rr(&here, TYPE_HTTPS, 300, &svcb_data(1, ".", &params))], &[], &[]);
        assert_eq!(records(&without_addresses(&m, true).unwrap())[0].3, "prio=1 target= 0:\0\u{1} 1:\u{2}h2");
        let params = [param(0, &[0, 6]), param(6, &[0; 16])].concat();
        let m = reply(&q, &[rr(&here, TYPE_HTTPS, 300, &svcb_data(1, ".", &params))], &[], &[]);
        assert_eq!(records(&without_addresses(&m, true).unwrap())[0].3, "prio=1 target=");

        // Nothing to take out: the very same bytes.
        let soa = [wire("ns.example.com"), vec![0xC0, 16], vec![0, 0, 0, 7], vec![0; 16]].concat();
        let nodata = reply(&q, &[], &[rr(&[0xC0, 16], TYPE_SOA, 900, &soa)], &[]);
        assert_eq!(without_addresses(&nodata, true).unwrap(), nodata);
        let plain = reply(&q, &[rr(&here, TYPE_HTTPS, 300, &svcb_data(1, ".", &param(1, b"\x02h3")))], &[], &[]);
        assert_eq!(without_addresses(&plain, true).unwrap(), plain);

        // A CNAME to another name, or a TargetName other than ".": fine
        // through the tunnel, not for a direct name.
        let cname = rr(&here, TYPE_CNAME, 60, &wire("edge.example.net"));
        let at_target = rr(&wire("edge.example.net"), TYPE_HTTPS, 300, &svcb_data(1, ".", &hinted_params()));
        let soa_rr = rr(&[0xC0, 16], TYPE_SOA, 900, &soa);
        let m = reply(&q, &[cname, at_target], &[soa_rr], &[]);
        assert_eq!(without_addresses(&m, true), None);
        let out = records(&without_addresses(&m, false).unwrap());
        assert_eq!(out[0], ("www.example.com".into(), TYPE_CNAME, 60, "edge.example.net".into()));
        assert_eq!(out[1].3, "prio=1 target= 1:\u{2}h3\u{2}h2 5:ech-config-bytes");
        assert_eq!(out[2], ("example.com".into(), TYPE_SOA, 900, "ns.example.com example.com [0, 0, 0, 7]".into()));
        let m = reply(&q, &[rr(&here, TYPE_HTTPS, 300, &svcb_data(1, "pool.example.net", &hinted_params()))], &[], &[]);
        assert_eq!(without_addresses(&m, true), None);
        assert_eq!(records(&without_addresses(&m, false).unwrap())[0].3, "prio=1 target=pool.example.net 1:\u{2}h3\u{2}h2 5:ech-config-bytes");

        // Broken messages are not rewritten.
        let mut short = reply(&q, &[rr(&here, TYPE_HTTPS, 300, &svcb_data(1, ".", &hinted_params()))], &[], &[]);
        short.truncate(short.len() - 3);
        assert_eq!(without_addresses(&short, false), None);
        let mut lying = reply(&q, &[rr(&here, TYPE_HTTPS, 300, &svcb_data(1, ".", &hinted_params()))], &[], &[]);
        let last = lying.len() - 1;
        lying[last - 17] = 0xFF; // ipv6hint's length runs past the record
        assert_eq!(without_addresses(&lying, false), None);
        let mut looped = m.clone();
        looped[12] = 0xC0;
        looped[13] = 12;
        assert_eq!(without_addresses(&looped, false), None);
    }

    /// A fake upstream on loopback answering every query with `ip`.
    #[test]
    fn proxied_names_answer_from_their_range_before_the_direct_list() {
        let (local, local_seen) = fake_udp([192, 0, 2, 7], false);
        let (tunnel, tunnel_seen) = fake_udp([10, 9, 9, 9], false);
        let forwarder = Forwarder::new("127.0.0.1:0".parse().unwrap(), 53, Duration::from_secs(1),
            vec!["shared.example".into(), "direct.example".into()],
            Upstreams { tunnel: vec![format!("127.0.0.1:{tunnel}")], local: vec![format!("127.0.0.1:{local}")],
                physical_if: None, tunnel_if: Some(loopback_interface().into()) }, None);
        let routing = crate::split_proxy::Routing::new(crate::split_proxy::Table::parse(&[
            "proxy:0 socks5 127.0.0.1 1080", "via:0:shared.example", "via:0:full:only.example"]));
        forwarder.set_proxy(Some(routing.clone()));
        let inner = forwarder.inner();
        // In both lists: the proxy wins, and no DNS server hears the name.
        let a = inner.resolve(&query("www.shared.example", TYPE_A, 1)).unwrap();
        let ips = ipv4_answers(&a);
        assert_eq!(ips.len(), 1);
        assert!(crate::split_proxy::is_fake(ips[0]));
        assert_eq!(forwarder.name_for(ips[0]).as_deref(), Some("www.shared.example"));
        for qtype in [TYPE_AAAA, TYPE_HTTPS, TYPE_MX] {
            let other = inner.resolve(&query("only.example", qtype, 2)).unwrap();
            assert_eq!(u16::from_be_bytes([other[6], other[7]]), 0, "type {qtype}: empty answer");
            assert_eq!(other[3] & 0x0f, 0);
        }
        assert_eq!(local_seen.load(Ordering::SeqCst) + tunnel_seen.load(Ordering::SeqCst), 0);
        // The direct list and the VPN keep working for everything else.
        assert_eq!(ipv4_answers(&inner.resolve(&query("direct.example", TYPE_A, 3)).unwrap()), vec![Ipv4Addr::new(192, 0, 2, 7)]);
        assert_eq!(ipv4_answers(&inner.resolve(&query("vpn.example", TYPE_A, 4)).unwrap()), vec![Ipv4Addr::new(10, 9, 9, 9)]);
        // Without proxy rules (an older App, or none set) nothing changes.
        forwarder.set_proxy(None);
        assert_eq!(ipv4_answers(&inner.resolve(&query("www.shared.example", TYPE_A, 5)).unwrap()), vec![Ipv4Addr::new(192, 0, 2, 7)]);
    }

    #[test]
    fn proxy_server_name_stays_on_local_dns_when_its_own_rules_match() {
        let upstream = Ipv4Addr::new(192, 0, 2, 7);
        let (local, local_seen) = fake_udp(upstream.octets(), false);
        let (tunnel, tunnel_seen) = fake_udp([198, 51, 100, 9], false);
        let forwarder = Forwarder::new("127.0.0.1:0".parse().unwrap(), 53, Duration::from_secs(1),
            vec!["directserver:Proxy.Shared.Example.".into(), "shared.example".into(), "except:ipcidr:192.0.2.0/24".into()],
            Upstreams { tunnel: vec![format!("127.0.0.1:{tunnel}")], local: vec![format!("127.0.0.1:{local}")],
                physical_if: None, tunnel_if: Some(loopback_interface().into()) }, None);
        let routing = crate::split_proxy::Routing::new(crate::split_proxy::Table::parse(&[
            "proxy:0 socks5 proxy.shared.example 1080",
            "via:0:shared.example", "via:0:ipcidr:192.0.2.0/24",
        ]));
        forwarder.set_proxy(Some(routing.clone()));
        let inner = forwarder.inner();
        let resolve = |name| ipv4_answers(&inner.resolve(&query(name, TYPE_A, 1)).unwrap());

        assert_eq!(resolve("proxy.shared.example"), [upstream]);
        assert_eq!(inner.resolve_plain("proxy.shared.example"), [upstream]);
        let sibling = resolve("www.shared.example");
        assert_eq!(routing.proxy_for(sibling[0]), Some(0));
        assert_eq!(local_seen.load(Ordering::SeqCst), 2);
        assert_eq!(tunnel_seen.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn proxy_address_rules_follow_direct_names_and_precede_direct_addresses() {
        // Both upstreams answer 1.2.3.4, inside the proxy's geoip-style range
        // and inside the direct list's range.
        let (local, _) = fake_udp([1, 2, 3, 4], false);
        let (tunnel, tunnel_seen) = fake_udp([1, 2, 3, 4], false);
        let forwarder = Forwarder::new("127.0.0.1:0".parse().unwrap(), 53, Duration::from_secs(1),
            vec!["named-direct.example".into(), "ipcidr:1.2.3.0/24".into()],
            Upstreams { tunnel: vec![format!("127.0.0.1:{tunnel}")], local: vec![format!("127.0.0.1:{local}")],
                physical_if: None, tunnel_if: Some(loopback_interface().into()) }, None);
        let routing = crate::split_proxy::Routing::new(crate::split_proxy::Table::parse(&[
            "proxy:0 socks5 127.0.0.1 1080", "via:0:ipcidr:1.2.3.0/24"]));
        forwarder.set_proxy(Some(routing.clone()));
        let inner = forwarder.inner();
        // A direct name rule beats the proxy's address rule.
        assert_eq!(ipv4_answers(&inner.resolve(&query("named-direct.example", TYPE_A, 1)).unwrap()), vec![Ipv4Addr::new(1, 2, 3, 4)]);
        // The proxy's address rule beats the direct list's address rule:
        // asked through the VPN's DNS, answered with our address.
        let seen = tunnel_seen.load(Ordering::SeqCst);
        let ips = ipv4_answers(&inner.resolve(&query("cdn.example", TYPE_A, 2)).unwrap());
        assert_eq!(tunnel_seen.load(Ordering::SeqCst), seen + 1);
        assert!(ips.len() == 1 && crate::split_proxy::is_fake(ips[0]), "{ips:?}");
        // Its HTTPS record cannot carry address hints around the proxy.
        let https = inner.resolve(&query("cdn.example", TYPE_HTTPS, 3)).unwrap();
        assert_eq!(u16::from_be_bytes([https[6], https[7]]), 0);
    }

    fn fake_udp(ip: [u8; 4], truncate: bool) -> (u16, Arc<AtomicUsize>) {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = s.local_addr().unwrap().port();
        let count = Arc::new(AtomicUsize::new(0));
        let c = Arc::clone(&count);
        std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            while let Ok((n, from)) = s.recv_from(&mut buf) {
                c.fetch_add(1, Ordering::SeqCst);
                let _ = s.send_to(&answer(&buf[..n], ip, truncate), from);
            }
        });
        (port, count)
    }

    fn fake_tcp_on(port: u16, ip: [u8; 4]) -> Arc<AtomicUsize> {
        let l = TcpListener::bind(("127.0.0.1", port)).unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let c = Arc::clone(&count);
        std::thread::spawn(move || {
            for mut s in l.incoming().flatten() {
                if let Some(q) = read_framed(&mut s) {
                    c.fetch_add(1, Ordering::SeqCst);
                    let _ = write_framed(&mut s, &answer(&q, ip, false));
                }
            }
        });
        count
    }

    fn ask(q: &[u8], port: u16) -> Option<Vec<u8>> {
        let s = UdpSocket::bind("127.0.0.1:0").ok()?;
        s.set_read_timeout(Some(Duration::from_secs(6))).ok()?;
        s.send_to(q, ("127.0.0.1", port)).ok()?;
        let mut buf = [0u8; 4096];
        let n = s.recv(&mut buf).ok()?;
        Some(buf[..n].to_vec())
    }

    fn free_port() -> u16 {
        // Keep listener fixtures away from ordinary clients' default ephemeral
        // range. Register the temporary reservations with the same exec fence.
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        for _ in 0..10000 {
            let port=(20000+(std::process::id() as usize+NEXT.fetch_add(1,Ordering::Relaxed))%10000) as u16;
            let address=SocketAddrV4::new(Ipv4Addr::LOCALHOST,port);
            let Ok(udp)=crate::child_io::udp_bind(address) else {continue};
            if crate::child_io::creation(||TcpListener::bind(address)).is_ok() {drop(udp);return port;}
        }
        panic!("no available loopback test listener port");
    }

    #[test]
    fn rule_change_rejects_late_direct_answer() {
      for change in ["rules", "network", "stop"] {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let server = socket.local_addr().unwrap().to_string();
        let (seen_tx, seen_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let upstream = std::thread::spawn(move || {
            let mut buf = [0; 512];
            let (n, from) = socket.recv_from(&mut buf).unwrap();
            seen_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            socket.send_to(&answer(&buf[..n], [203, 0, 113, 1], false), from).unwrap();
        });
        let hits = Arc::new(AtomicUsize::new(0));
        let h = hits.clone();
        let fwd = Forwarder::new(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0), 53,
            Duration::from_secs(1), vec!["example.com".into()],
            Upstreams { tunnel: vec![], local: vec![server], physical_if: None, tunnel_if: Some(loopback_interface().into()) },
            Some(Box::new(move |_, _| { h.fetch_add(1, Ordering::SeqCst); })));
        let inner = fwd.inner().clone();
        let pending = std::thread::spawn(move || inner.resolve(&query("example.com", TYPE_A, 33)));
        seen_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        match change {
            "rules" => fwd.set_rules(&[]),
            "network" => fwd.set_upstreams(Upstreams { tunnel: vec![], local: vec![], physical_if: None, tunnel_if: None }),
            _ => fwd.stop(),
        }
        release_tx.send(()).unwrap();
        assert!(pending.join().unwrap().is_none(), "old rules must not publish a late answer");
        assert_eq!(hits.load(Ordering::SeqCst), 0, "old reply must not add a route");
        upstream.join().unwrap();
      }
    }

    #[test]
    fn protected_names_answer_with_verified_entries_and_a_short_ttl() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let server = socket.local_addr().unwrap().to_string();
        let upstream = std::thread::spawn(move || {
            let mut buf = [0; 512];
            for _ in 0..2 {
                let (n, from) = socket.recv_from(&mut buf).unwrap();
                socket.send_to(&answer(&buf[..n], [203, 0, 113, 1], false), from).unwrap();
            }
        });
        let fwd = Forwarder::new(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0), 53, Duration::from_secs(1), vec![],
            Upstreams { tunnel: vec![server], local: vec![], physical_if: None, tunnel_if: Some(loopback_interface().into()) },
            None);
        let sites = crate::egress_gate::ProtectedSites::new(&[crate::egress_gate::SiteGroup { id: 1, sites: vec!["protected.example".into()] }]);
        fwd.set_parsed_rules(SplitRules::new(&Vec::<String>::new()).with_protection(Some(Arc::new(sites))));
        fwd.set_protected_answer_hook(Some(Box::new(|name, answer| {
            (name == "protected.example" && answer == [Ipv4Addr::new(203, 0, 113, 1)]).then(|| vec![Ipv4Addr::new(198, 51, 100, 7)])
        })));
        let reply = fwd.inner().resolve(&query("Protected.example", TYPE_A, 7)).unwrap();
        assert_eq!(ipv4_answers(&reply), vec![Ipv4Addr::new(198, 51, 100, 7)], "the verified entry replaces the answer");
        assert_eq!(&reply[..2], &[0, 7]);
        assert_eq!(u32::from_be_bytes(reply[reply.len() - 10..reply.len() - 6].try_into().unwrap()), 60, "a short TTL");
        let other = fwd.inner().resolve(&query("other.example", TYPE_A, 8)).unwrap();
        assert_eq!(ipv4_answers(&other), vec![Ipv4Addr::new(203, 0, 113, 1)], "unprotected names keep the resolver's answer");
        upstream.join().unwrap();
        assert_eq!(a_answer(&query("x.example", TYPE_AAAA, 1), &[Ipv4Addr::LOCALHOST], 60), None, "only IN A questions");
    }

    #[test]
    fn proxy_updates_leave_both_egress_doh_groups_able_to_connect() {
        use crate::egress_control::{EgressConfig, Group};
        use crate::rule_dns::{Config, Endpoint};

        let names = ["first.example", "second.example"];
        let dns = Config {
            primary: "https://192.0.2.53/dns-query".into(),
            backup: None,
            doh: true,
            fallback: None,
        };
        let protection = EgressConfig {
            enabled: true,
            groups: names.iter().enumerate().map(|(index, name)| Group {
                id: index as u32 + 1,
                enabled: true,
                sites: vec![format!("full:{name}")],
                expect: vec!["ZZ".into()],
                dns: Some(dns.clone()),
                ..Group::default()
            }).collect(),
            ..EgressConfig::default()
        };
        let forwarder = Forwarder::new(
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
            53,
            Duration::from_secs(1),
            vec![],
            Upstreams {
                tunnel: vec![], local: vec![], physical_if: None, tunnel_if: Some(loopback_interface().into()),
            },
            None,
        );
        forwarder.set_parsed_rules(SplitRules::default().with_protection(Some(Arc::new(protection.protected_sites()))));
        let routing = crate::split_proxy::Routing::new(crate::split_proxy::Table::default());
        for routing in [Some(routing), None] {
            forwarder.set_proxy(routing);
            let settings = forwarder.inner.settings.read().unwrap();
            let sites = settings.rules.protected.as_ref().unwrap();
            let epoch = settings.epoch;
            for (index, name) in names.iter().enumerate() {
                let policy = sites.dns_for_name(name).expect("the protected group has its own DoH policy");
                let request = query(name, TYPE_A, index as u16);
                let mut connects = 0;
                policy.exchange(&request, epoch, Duration::from_secs(1), |endpoint, deadline| {
                    assert!(matches!(endpoint, Endpoint::Https { host, .. } if host == "192.0.2.53"));
                    forwarder.inner.tunnel_https.query(epoch, endpoint, &request, deadline, || {
                        connects += 1;
                        Err(QueryError::ConnectionRefused)
                    })
                });
                assert_eq!(connects, 1, "{name} must try its DoH endpoint before reporting a connection failure");
            }
        }
    }

    #[test]
    fn single_address_fast_path_matches_the_strict_decoder_for_mutations() {
        for name in ["vpn.example", "V_Pn.Example", "xn--example.example"] {
            let q=query(name,TYPE_A,42); let good=answer(&q,[198,51,100,9],false);
            assert_eq!(answer_addresses(&good,&q),strict_answer_addresses(&good,&q));
            for index in 0..good.len() { for value in [0,1,2,0x3f,0x40,0x80,0xc0,0xff] {
                let mut mutated=good.clone(); mutated[index]=value;
                assert_eq!(answer_addresses(&mutated,&q),strict_answer_addresses(&mutated,&q),"{name} at {index}={value}");
            }}
            for length in 0..good.len() {assert_eq!(answer_addresses(&good[..length],&q),strict_answer_addresses(&good[..length],&q));}
        }
    }

    #[test]
    fn same_id_is_not_enough_to_accept_dns_answer() {
        let q = query("vpn.example", TYPE_A, 42);
        let wrong = answer(&query("direct.example", TYPE_A, 42), [203, 0, 113, 9], false);
        assert!(!same_id(&wrong, &q), "a different question must be rejected");
    }

    #[test]
    fn vpn_queries_require_a_current_interface_for_udp_and_tcp() {
        let (port, seen) = fake_udp([198, 51, 100, 2], false);
        let fwd = Forwarder::new(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0), port,
            Duration::from_millis(100), vec!["direct.example".into()],
            Upstreams { tunnel: vec!["127.0.0.1".into()], local: vec!["127.0.0.1".into()],
                physical_if: Some(loopback_interface().into()), tunnel_if: None }, None);
        let q = query("vpn.example", TYPE_A, 1);
        assert!(fwd.inner.resolve(&q).is_none());
        assert!(fwd.bound_tunnel_interface().is_none());
        assert_eq!(seen.load(Ordering::SeqCst), 0);
        // Direct DNS remains on the physical interface while VPN DNS waits.
        assert!(fwd.inner.resolve(&query("direct.example", TYPE_A, 2)).is_some());
        for interface in ["ac-missing-interface", loopback_interface()] {
            fwd.set_upstreams(Upstreams { tunnel: vec!["127.0.0.1".into()], local: vec![],
                physical_if: None, tunnel_if: Some(interface.into()) });
            assert_eq!(fwd.inner.resolve(&q).is_some(), interface == loopback_interface());
            assert_eq!(fwd.bound_tunnel_interface().is_some(), interface == loopback_interface());
            assert_eq!(exchange(&q, &["127.0.0.1".into()], port, Some("ac-missing-interface"), Duration::from_millis(50)), None);
        }
        assert_eq!(seen.load(Ordering::SeqCst), 2, "invalid binding never falls back to an unbound socket");
    }

    #[test]
    fn udp_rejects_a_reply_from_another_source_and_wrong_question() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        let t = std::thread::spawn(move || {
            let mut buf = [0; 512];
            let (n, peer) = server.recv_from(&mut buf).unwrap();
            let other = UdpSocket::bind("127.0.0.1:0").unwrap();
            other.send_to(&answer(&buf[..n], [203, 0, 113, 66], false), peer).unwrap();
            let wrong = query("wrong.example", TYPE_A, 77);
            server.send_to(&answer(&wrong, [203, 0, 113, 77], false), peer).unwrap();
            server.send_to(&answer(&buf[..n], [198, 51, 100, 2], false), peer).unwrap();
        });
        let a = udp_exchange(&query("vpn.example", TYPE_A, 77), "127.0.0.1", port,
            InterfaceBinding::new(loopback_interface()).as_ref(), Duration::from_secs(1)).unwrap();
        assert_eq!(ipv4_answers(&a), vec![Ipv4Addr::new(198, 51, 100, 2)]);
        t.join().unwrap();
    }

    #[test]
    fn only_related_cname_addresses_can_change_routes() {
        let q = query("direct.example", TYPE_A, 10);
        let here = [0xc0, 12];
        let records = [rr(&here, TYPE_CNAME, 60, &wire("edge.example")),
            rr(&wire("edge.example"), TYPE_A, 60, &[198, 51, 100, 2]),
            rr(&wire("unrelated.example"), TYPE_A, 60, &[203, 0, 113, 9])];
        let a = reply(&q, &records, &[], &[]);
        assert_eq!(answer_addresses(&a, &q), Some(vec![Ipv4Addr::new(198, 51, 100, 2)]));
        let mut bad_class = a.clone();
        let (_, end) = read_labels(&bad_class, q.len()).unwrap();
        bad_class[end + 3] = 3;
        assert_eq!(answer_addresses(&bad_class, &q), None);
    }

    #[test]
    fn repeated_observation_skips_only_engine_work_not_dns_or_epoch_validation() {
        let (port, queries) = fake_udp([198, 51, 100, 2], false);
        let commits = Arc::new(AtomicUsize::new(0)); let count = commits.clone();
        let fwd = Forwarder::with_answer_hook(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0), port,
            Duration::from_millis(100), vec![], Upstreams { tunnel: vec!["127.0.0.1".into()], local: vec![],
                physical_if: None, tunnel_if: Some(loopback_interface().into()) }, None,
            Some(Box::new(move |_| { count.fetch_add(1, Ordering::SeqCst); true })));
        let q = query("vpn.example", TYPE_A, 1);
        assert!(fwd.inner.resolve(&q).is_some()); assert!(fwd.inner.resolve(&q).is_some());
        assert_eq!(queries.load(Ordering::SeqCst), 2); assert_eq!(commits.load(Ordering::SeqCst), 1);
        fwd.set_rules(&["another.example".into()]);
        assert!(fwd.inner.resolve(&q).is_some());
        assert_eq!(commits.load(Ordering::SeqCst), 2, "old acknowledgements cannot survive a rule generation");
        fwd.stop(); assert!(fwd.inner.resolve(&q).is_none());
        assert_eq!(fwd.inner.acknowledged.lock().unwrap().capacity(), 0);
        assert_eq!(fwd.inner.names.lock().unwrap().capacity(), 0);
    }

    #[test]
    fn gateway_permits_cap_inflight_work_and_expired_work_does_not_query() {
        let _serial=GATEWAY_TEST_LOCK.lock().unwrap();
        let permits: Vec<_>=(0..MAX_GATEWAY_INFLIGHT).map(|_|GatewayPermit::claim().unwrap()).collect();
        assert!(GatewayPermit::claim().is_none()); drop(permits);
        let mut permit=GatewayPermit::claim().unwrap(); permit.deadline=Instant::now()-Duration::from_millis(1);
        assert!(!permit.active());
        assert!(resolve_gateway_with(&permit,"203.0.113.1",&[],"lo0").is_empty());
    }

    #[test]
    fn slow_tcp_dns_cannot_extend_gateway_budget_or_keep_permits() {
        let _serial=GATEWAY_TEST_LOCK.lock().unwrap();
        let server=TcpListener::bind("127.0.0.1:0").unwrap(); let port=server.local_addr().unwrap().port();
        let udp=UdpSocket::bind(("127.0.0.1",port)).unwrap();
        let u=std::thread::spawn(move || { let mut b=[0;512]; let (n,peer)=udp.recv_from(&mut b).unwrap(); udp.send_to(&answer(&b[..n],[198,51,100,1],true),peer).unwrap(); });
        let t=std::thread::spawn(move || {
            let (mut peer,_)=server.accept().unwrap();
            #[cfg(target_os="macos")] socket2::SockRef::from(&peer).set_nosigpipe(true).unwrap();
            let q=read_framed(&mut peer).unwrap(); let a=answer(&q,[198,51,100,1],false);
            if peer.write_all(&(a.len() as u16).to_be_bytes()).is_ok() { for byte in a { if peer.write_all(&[byte]).is_err(){break;} std::thread::sleep(Duration::from_millis(120)); } }
        });
        let start=Instant::now();
        assert!(resolve_gateway("gw.example",&[format!("127.0.0.1:{port}")],loopback_interface()).is_empty());
        assert!(start.elapsed()<Duration::from_millis(1400));
        u.join().unwrap(); t.join().unwrap();
        assert_eq!(dhcp_dns(&[192,168,1,1,192,168,1,2]),vec!["192.168.1.1","192.168.1.2"]);
        assert!(dhcp_dns(&[1,2,3]).is_empty());
    }

    #[test]
    fn gateway_bootstrap_is_bounded_validated_and_interface_bound() {
        let _serial=GATEWAY_TEST_LOCK.lock().unwrap();
        let (port, seen) = fake_udp([198, 51, 100, 2], false);
        let servers = vec![format!("127.0.0.1:{port}")];
        assert_eq!(resolve_gateway("gw.example", &servers, loopback_interface()), vec!["198.51.100.2"]);
        assert!(resolve_gateway("gw.example", &servers, "ac-no-interface").is_empty());
        assert!(resolve_gateway("not a name;command", &servers, loopback_interface()).is_empty());
        assert_eq!(resolve_gateway("203.0.113.1", &[], "ac-no-interface"), vec!["203.0.113.1"]);
        assert_eq!(seen.load(Ordering::SeqCst), 1, "invalid bindings/hosts never fall back to another resolver");
    }

    #[test]
    fn forwards_and_routes_before_answering() {
        let (local, local_count) = fake_udp([203, 0, 113, 1], false);
        let (tunnel, tunnel_count) = fake_udp([198, 51, 100, 2], false);
        let (trunc, _) = fake_udp([198, 51, 100, 4], true);
        let trunc_tcp = fake_tcp_on(trunc, [198, 51, 100, 4]);
        let dead = free_port();
        let (tx, rx) = mpsc::channel::<String>();
        let hook_tx = Mutex::new(tx.clone());
        let hook: DirectHook = Box::new(move |entry, ips| {
            std::thread::sleep(Duration::from_millis(100));
            let ips: Vec<String> = ips.iter().map(|i| i.to_string()).collect();
            hook_tx.lock().unwrap().send(format!("direct {} {}", entry, ips.join(","))).unwrap();
        });
        let port = free_port();
        let fwd = Forwarder::new(
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, port), 53, Duration::from_millis(500),
            vec!["sitea.com".into()],
            Upstreams {
                tunnel: vec![format!("127.0.0.1:{dead}"), format!("127.0.0.1:{tunnel}")],
                local: vec![format!("127.0.0.1:{local}")],
                physical_if: None,
                tunnel_if: Some(loopback_interface().into()),
            },
            Some(hook),
        );
        fwd.start().unwrap();

        let a = ask(&query("www.sitea.com", TYPE_A, 1), port).unwrap();
        tx.send("answer".into()).unwrap();
        assert_eq!(ipv4_answers(&a), vec![Ipv4Addr::new(203, 0, 113, 1)]);
        assert_eq!(rx.recv().unwrap(), "direct sitea.com 203.0.113.1");
        assert_eq!(rx.recv().unwrap(), "answer", "routed before the answer came back");
        assert_eq!(fwd.name_for(Ipv4Addr::new(203, 0, 113, 1)).as_deref(), Some("www.sitea.com"));

        let a = ask(&query("www.sitea.com", TYPE_AAAA, 2), port).unwrap();
        assert_eq!(a[7], 0);
        // HTTPS: asked of the local DNS, passed on without its hints.
        let a = ask(&query("www.sitea.com", TYPE_HTTPS, 3), port).unwrap();
        let shown = "prio=1 target= 1:\u{2}h3\u{2}h2 5:ech-config-bytes";
        assert_eq!(records(&a), vec![("www.sitea.com".into(), TYPE_HTTPS, 300, shown.into())]);
        assert_eq!(local_count.load(Ordering::SeqCst), 2);

        let a = ask(&query("intranet.example", TYPE_A, 4), port).unwrap();
        assert_eq!(ipv4_answers(&a), vec![Ipv4Addr::new(198, 51, 100, 2)]);
        let before = tunnel_count.load(Ordering::SeqCst);
        let a = ask(&query("intranet.example", TYPE_AAAA, 5), port).unwrap();
        assert_eq!((a[7], a[3] & 0x0F), (0, 0));
        assert_eq!(tunnel_count.load(Ordering::SeqCst), before);
        let a = ask(&query("intranet.example", TYPE_HTTPS, 9), port).unwrap();
        assert_eq!(records(&a), vec![("intranet.example".into(), TYPE_HTTPS, 300, shown.into())]);

        fwd.set_upstreams(Upstreams {
            tunnel: vec![format!("127.0.0.1:{trunc}")],
            local: vec![format!("127.0.0.1:{local}")],
            physical_if: None,
            tunnel_if: Some(loopback_interface().into()),
        });
        let a = ask(&query("big.example", TYPE_A, 6), port).unwrap();
        assert_eq!(ipv4_answers(&a), vec![Ipv4Addr::new(198, 51, 100, 4)]);
        assert_eq!(trunc_tcp.load(Ordering::SeqCst), 1);

        // TCP clients.
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        write_framed(&mut s, &query("m.sitea.com", TYPE_A, 0x4321)).unwrap();
        let a = read_framed(&mut s).unwrap();
        assert_eq!(ipv4_answers(&a), vec![Ipv4Addr::new(203, 0, 113, 1)]);
        assert_eq!(rx.recv().unwrap(), "direct sitea.com 203.0.113.1");

        // geoip: through the tunnel, routed direct when in range.
        fwd.set_rules(&["ipcidr:198.51.100.0/24".to_string()]);
        let a = ask(&query("www.siteb.com", TYPE_A, 7), port).unwrap();
        tx.send("answer".into()).unwrap();
        assert_eq!(ipv4_answers(&a), vec![Ipv4Addr::new(198, 51, 100, 4)]);
        assert_eq!(rx.recv().unwrap(), "direct siteb.com 198.51.100.4");
        assert_eq!(rx.recv().unwrap(), "answer");

        // Stop frees the port at once; start again works.
        fwd.stop();
        assert!(UdpSocket::bind(("127.0.0.1", port)).is_ok());
        fwd.start().unwrap();
        fwd.set_rules(&[]);
        let _ = ask(&query("www.sitea.com", TYPE_A, 8), port).unwrap();
        assert!(rx.try_recv().is_err(), "a removed rule routes nothing");
        fwd.stop();
    }
    #[test]
    fn stopped_forwarder_releases_listener_while_answer_ack_is_pending() {
        let (upstream,_)=fake_udp([203,0,113,9],false);
        let (entered,ready)=mpsc::channel();let (release,wait)=mpsc::channel();let wait=Mutex::new(wait);
        let hook:AnswerHook=Box::new(move |_|{entered.send(()).unwrap();wait.lock().unwrap().recv_timeout(Duration::from_secs(3)).unwrap();true});
        let port=free_port();
        let forwarder=Forwarder::with_answer_hook(SocketAddrV4::new(Ipv4Addr::LOCALHOST,port),53,Duration::from_millis(500),vec!["direct.example".into()],Upstreams{tunnel:vec![],local:vec![format!("127.0.0.1:{upstream}")],physical_if:None,tunnel_if:None},None,Some(hook));
        forwarder.start().unwrap();
        let client=UdpSocket::bind("127.0.0.1:0").unwrap();client.send_to(&query("direct.example",TYPE_A,1),("127.0.0.1",port)).unwrap();
        ready.recv_timeout(Duration::from_secs(2)).unwrap();
        forwarder.stop();
        let rebound=UdpSocket::bind(("127.0.0.1",port));
        release.send(()).unwrap();
        assert!(rebound.is_ok(),"stop retained the UDP listener through an outstanding policy acknowledgement: {:?}",rebound.err());
    }

    #[test]
    fn a_hung_path_cannot_take_the_other_paths_worker_slots() {
        // Direct (local) DNS exchanges already fill their per-path budget, as
        // when the local DNS hangs or is blocked: further direct queries are
        // dropped at once, company DNS still resolves (and vice versa).
        assert!(PATH_INFLIGHT < MAX_INFLIGHT, "each path must leave worker slots to the other");
        let (vpn_port, vpn_seen) = fake_udp([198, 51, 100, 4], false);
        let (local_port, local_seen) = fake_udp([203, 0, 113, 4], false);
        let forwarder = Forwarder::new(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0), 53, Duration::from_millis(500),
            vec!["direct.example".into()],
            Upstreams { tunnel: vec![format!("127.0.0.1:{vpn_port}")], local: vec![format!("127.0.0.1:{local_port}")],
                physical_if: None, tunnel_if: Some(loopback_interface().into()) }, None);
        let inner = forwarder.inner();
        inner.path_inflight[1].store(PATH_INFLIGHT, Ordering::SeqCst);
        assert!(inner.resolve(&query("a.direct.example", TYPE_A, 1)).is_none());
        assert_eq!(local_seen.load(Ordering::SeqCst), 0, "a full path does not query its upstream");
        assert!(inner.resolve(&query("company.example", TYPE_A, 2)).is_some());
        assert_eq!(inner.path_inflight[0].load(Ordering::SeqCst), 0, "the slot is returned after the exchange");
        inner.path_inflight[1].store(0, Ordering::SeqCst);
        inner.path_inflight[0].store(PATH_INFLIGHT, Ordering::SeqCst);
        assert!(inner.resolve(&query("company2.example", TYPE_A, 3)).is_none());
        assert!(inner.resolve(&query("b.direct.example", TYPE_A, 4)).is_some());
        assert_eq!((vpn_seen.load(Ordering::SeqCst), local_seen.load(Ordering::SeqCst)), (1, 1));
        assert_eq!(inner.path_inflight[1].load(Ordering::SeqCst), 0);
    }

    #[test]
    fn worker_forwards_large_udp_answers_without_truncation() {
        let message = query("large.example", 16, 7);
        let mut answer = message.clone();
        answer[2..4].copy_from_slice(&[0x81, 0x80]);
        answer[6..8].copy_from_slice(&[0, 1]);
        let mut text = Vec::new();
        // Stay below Darwin's default UDP send limit; still exceed the old
        // 4096-byte listener buffer while exercising the 128 KiB worker stack.
        for _ in 0..32 { text.push(255); text.extend([b'x'; 255]); }
        answer.extend([0xc0, 12, 0, 16, 0, 1, 0, 0, 0, 60]);
        answer.extend((text.len() as u16).to_be_bytes()); answer.extend(text);
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        server.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let address = server.local_addr().unwrap().to_string();
        let expected = answer.clone();
        let upstream = std::thread::spawn(move || {
            let mut bytes = [0; 512];
            let (n, peer) = server.recv_from(&mut bytes).unwrap();
            assert_eq!(&bytes[..n], message.as_slice());
            server.send_to(&answer, peer).unwrap();
        });
        let port = free_port();
        let forwarder = Forwarder::new(
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, port), 53, Duration::from_secs(1), vec!["large.example".into()],
            Upstreams { tunnel: vec![], local: vec![address], physical_if: None, tunnel_if: None }, None,
        );
        forwarder.start().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        client.send_to(&query("large.example", 16, 7), ("127.0.0.1", port)).unwrap();
        let mut bytes = vec![0; 65535];
        let (n, _) = client.recv_from(&mut bytes).unwrap();
        assert!(n > 8192);
        assert_eq!(&bytes[..n], expected.as_slice());
        forwarder.stop(); upstream.join().unwrap();
    }

    #[test]
    fn restart_works_before_old_dns_ack_finishes_and_discards_its_answer() {
        let (upstream, _) = fake_udp([203, 0, 113, 9], false);
        let (entered, ready) = mpsc::channel();
        let (release, wait) = mpsc::channel();
        let (finished, done) = mpsc::channel();
        let wait = Mutex::new(wait);
        let first = std::sync::atomic::AtomicBool::new(true);
        let hook: AnswerHook = Box::new(move |_| {
            if first.swap(false, Ordering::AcqRel) {
                entered.send(()).unwrap();
                wait.lock().unwrap().recv_timeout(Duration::from_secs(3)).unwrap();
                finished.send(()).unwrap();
            }
            true
        });
        let port = free_port();
        let forwarder = Forwarder::with_answer_hook(
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, port), 53, Duration::from_millis(200),
            vec!["direct.example".into()],
            Upstreams { tunnel: vec![], local: vec![format!("127.0.0.1:{upstream}")], physical_if: None, tunnel_if: None },
            None, Some(hook),
        );
        forwarder.start().unwrap();
        let old = UdpSocket::bind("127.0.0.1:0").unwrap();
        old.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
        old.send_to(&query("direct.example", TYPE_A, 1), ("127.0.0.1", port)).unwrap();
        ready.recv_timeout(Duration::from_secs(2)).unwrap();
        let old_session = forwarder.listening.lock().unwrap().as_ref().unwrap().replies.clone();
        let began = Instant::now();
        forwarder.stop();
        assert!(began.elapsed() < Duration::from_secs(1), "stop must not wait for an engine acknowledgement");
        forwarder.start().unwrap();
        let new_answer = ask(&query("new.direct.example", TYPE_A, 2), port).unwrap();
        assert_eq!(ipv4_answers(&new_answer), vec![Ipv4Addr::new(203, 0, 113, 9)]);
        // Even a job not yet started when stop ran cannot enter the new
        // session or query its upstream using old work.
        assert!(forwarder.inner.resolve_in_session(&query("direct.example", TYPE_A, 3), Some(&old_session.active)).is_none());
        release.send(()).unwrap();
        done.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(old.recv_from(&mut [0; 512]).is_err(), "old listener must never publish through its successor");
        forwarder.stop();
        assert!(UdpSocket::bind(("127.0.0.1", port)).is_ok());
    }

    #[test]
    fn old_tcp_client_cannot_query_the_restarted_forwarder() {
        let (upstream, queries) = fake_udp([203, 0, 113, 9], false);
        let port = free_port();
        let forwarder = Forwarder::new(
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, port), 53, Duration::from_millis(200),
            vec!["direct.example".into()],
            Upstreams { tunnel: vec![], local: vec![format!("127.0.0.1:{upstream}")], physical_if: None, tunnel_if: None }, None,
        );
        forwarder.start().unwrap();
        let mut old = TcpStream::connect(("127.0.0.1", port)).unwrap();
        old.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        while forwarder.inner.inflight.load(Ordering::Acquire) == 0 {
            assert!(Instant::now() < deadline, "TCP client was not accepted");
            std::thread::yield_now();
        }
        forwarder.stop();
        forwarder.start().unwrap();
        write_framed(&mut old, &query("direct.example", TYPE_A, 1)).unwrap();
        assert!(read_framed(&mut old).is_none());
        assert_eq!(queries.load(Ordering::Acquire), 0, "old TCP client must not use the new session's upstream");
        assert!(ask(&query("direct.example", TYPE_A, 2), port).is_some());
        assert_eq!(queries.load(Ordering::Acquire), 1);
        forwarder.stop();
    }

    #[test]
    fn concurrent_start_stop_and_failed_start_leave_no_listener() {
        let port = free_port();
        let forwarder = Arc::new(Forwarder::new(
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, port), 53, Duration::from_millis(50), vec![],
            Upstreams { tunnel: vec![], local: vec![], physical_if: None, tunnel_if: None }, None,
        ));
        let users: Vec<_> = (0..4).map(|_| {
            let forwarder = forwarder.clone();
            std::thread::spawn(move || for _ in 0..10 { forwarder.start().unwrap(); forwarder.stop(); })
        }).collect();
        for user in users { user.join().unwrap(); }
        forwarder.stop();
        let occupied = UdpSocket::bind(("127.0.0.1", port)).unwrap();
        assert!(forwarder.start().is_err());
        assert!(!forwarder.inner.settings.read().unwrap().enabled);
        assert!(forwarder.listening.lock().unwrap().is_none());
        drop(occupied);
        forwarder.start().unwrap();
        forwarder.stop();
        assert!(UdpSocket::bind(("127.0.0.1", port)).is_ok());
        assert!(TcpListener::bind(("127.0.0.1", port)).is_ok());
    }

    #[test]
    fn gateway_bootstrap_accepts_an_ordinary_slow_physical_resolver() {
        let _serial=GATEWAY_TEST_LOCK.lock().unwrap();
        let server=UdpSocket::bind("127.0.0.1:0").unwrap();let address=server.local_addr().unwrap().to_string();
        server.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let responder=std::thread::spawn(move || {let mut bytes=[0;512];let (n,peer)=server.recv_from(&mut bytes).unwrap();
            std::thread::sleep(Duration::from_millis(350));let mut response=bytes[..n].to_vec();response[2..4].copy_from_slice(&[0x81,0x80]);response[6..8].copy_from_slice(&[0,1]);response.extend([0xc0,12,0,1,0,1,0,0,0,60,0,4,198,51,100,9]);let _=server.send_to(&response,peer);});
        let result=resolve_gateway("gateway.example",&[address],loopback_interface());responder.join().unwrap();
        assert_eq!(result,vec!["198.51.100.9"],"normal mobile RTT must fit within the bootstrap budget");
    }

    #[test]
    fn system_gateway_bootstrap_requires_a_fresh_unheld_verdict() {
        assert!(gateway_system_bootstrap(Some(false)));
        assert!(!gateway_system_bootstrap(Some(true)));
        assert!(!gateway_system_bootstrap(None));
    }

    #[test]
    fn local_dns_conflict_probe_uses_its_private_socket_and_short_budget() {
        let server=crate::child_io::udp_bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST,0)).unwrap();
        server.set_read_timeout(Some(Duration::from_millis(300))).unwrap();let port=server.local_addr().unwrap().port();
        let (tx,rx)=mpsc::channel();
        let worker=std::thread::spawn(move||{let mut bytes=[0;512];if let Ok((n,peer))=server.recv_from(&mut bytes){tx.send(bytes[..n].to_vec()).unwrap();server.send_to(b"busy",peer).unwrap();}});
        let busy=loopback_dns_busy(port,Duration::from_millis(200));worker.join().unwrap();
        assert!(busy,"a local responder must still be classified as port busy");
        assert_eq!(rx.recv().unwrap(),vec![0x41,0x43,1,0,0,1,0,0,0,0,0,0,9,b'l',b'o',b'c',b'a',b'l',b'h',b'o',b's',b't',0,0,1,0,1]);
        let silent=crate::child_io::udp_bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST,0)).unwrap();let start=Instant::now();
        assert!(!loopback_dns_busy(silent.local_addr().unwrap().port(),Duration::from_millis(40)));
        assert!(start.elapsed()<Duration::from_secs(1));
        assert!(!loopback_dns_busy(0,Duration::from_millis(40)));
    }

    #[test]
    fn protected_sites_follow_proxy_rules_and_local_egress_in_proxy_only() {
        let (tunnel_port, tunnel_seen) = fake_udp([198, 51, 100, 40], false);
        let (local_port, _) = fake_udp([203, 0, 113, 9], false);
        let protected = Arc::new(crate::egress_gate::ProtectedSites::new(&[
            crate::egress_gate::SiteGroup { id: 1, sites: vec!["prot.example".into(), "ipcidr:198.51.100.40/32".into()] },
        ]));
        let rules = SplitRules::new(&["prot.example", "direct.example"]).with_protection(Some(protected));
        let forwarder = Forwarder::new(
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
            53,
            Duration::from_secs(1),
            vec!["prot.example".into(), "direct.example".into()],
            Upstreams {
                tunnel: vec![format!("127.0.0.1:{tunnel_port}")],
                local: vec![format!("127.0.0.1:{local_port}")],
                physical_if: None,
                tunnel_if: Some(loopback_interface().into()),
            },
            None,
        );
        forwarder.set_parsed_rules(rules);
        let inner = forwarder.inner();
        inner.settings.write().unwrap().enabled = true;
        let table = crate::split_proxy::Table::parse(&[
            "proxy:0 socks5 127.0.0.1 1080",
            "via:0:domain:via-proxy.prot.example",
            "via:0:ipcidr:198.51.100.40/32",
        ]);
        let routing = crate::split_proxy::Routing::new(table);
        *inner.proxy.write().unwrap() = Some(routing.clone());

        // D1-A: protected name matching a proxy name rule gets our fake IP (no DNS sent).
        let before = tunnel_seen.load(Ordering::SeqCst);
        let ips = ipv4_answers(&inner.resolve(&query("via-proxy.prot.example", TYPE_A, 1)).unwrap());
        assert_eq!(ips.len(), 1);
        assert!(crate::split_proxy::is_fake(ips[0]), "proxy wins for protected name");
        assert_eq!(tunnel_seen.load(Ordering::SeqCst), before);

        // Protected site whose resolved address hits proxy ipcidr rule -> handed to proxy too (D1-A).
        let ips_addr = ipv4_answers(&inner.resolve(&query("only-cisco.prot.example", TYPE_A, 2)).unwrap());
        assert_eq!(ips_addr.len(), 1);
        assert!(crate::split_proxy::is_fake(ips_addr[0]), "proxy address rule also takes protected site");

        // Non-matching proxy table: with Cisco on (local_egress = false), stays on Cisco;
        // with proxy-only (local_egress = true), routed through local relay for exit checking (D2-A).
        let empty_routing = crate::split_proxy::Routing::new(crate::split_proxy::Table::default());
        *inner.proxy.write().unwrap() = Some(empty_routing.clone());
        let ips_vpn = ipv4_answers(&inner.resolve(&query("only-cisco.prot.example", TYPE_A, 3)).unwrap());
        assert_eq!(ips_vpn, vec![Ipv4Addr::new(198, 51, 100, 40)], "Cisco connected: tunnel DNS answers normally");

        let ctl = crate::egress_control::Controller::in_process(
            crate::egress_control::EgressConfig {
                enabled: true,
                prefetch: Some(0),
                groups: vec![crate::egress_control::Group {
                    id: 1, name: "P".into(), enabled: true,
                    sites: vec!["prot.example".into()], expect: vec!["ZZ".into()], ..Default::default()
                }],
                ..Default::default()
            },
            Arc::new(|_, _| None),
        ).unwrap();
        empty_routing.set_egress(Some(ctl.relay_gate()), true);
        let ips_local = ipv4_answers(&inner.resolve(&query("only-cisco.prot.example", TYPE_A, 4)).unwrap());
        assert_eq!(ips_local.len(), 1);
        assert!(crate::split_proxy::is_fake(ips_local[0]), "proxy-only D2-A routes protected name through local relay");
        let aaaa = inner.resolve(&query("only-cisco.prot.example", TYPE_AAAA, 5)).unwrap();
        assert_eq!(u16::from_be_bytes([aaaa[6], aaaa[7]]), 0, "no IPv6 bypass");
    }

}
