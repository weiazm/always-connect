//! DNS message parsing, validation and rewriting.

use std::net::Ipv4Addr;
pub const TYPE_A: u16 = 1;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_SVCB: u16 = 64;
pub const TYPE_HTTPS: u16 = 65;
const TYPE_NS: u16 = 2;
pub(super) const TYPE_CNAME: u16 = 5;
pub(super) const TYPE_SOA: u16 = 6;
const TYPE_PTR: u16 = 12;
pub(super) const TYPE_MX: u16 = 15;
const TYPE_SRV: u16 = 33;
const TYPE_DNAME: u16 = 39;
/// SvcParamKeys (RFC 9460 §14.3.2).
const SVC_MANDATORY: u16 = 0;
const SVC_IPV4HINT: u16 = 4;
const SVC_IPV6HINT: u16 = 6;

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

pub(super) fn answer_succeeded(answer: Option<&[u8]>) -> bool {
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
pub(super) fn read_labels(m: &[u8], start: usize) -> Option<(Vec<Vec<u8>>, usize)> {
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

pub(super) fn is_service(qtype: u16) -> bool {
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

pub(super) fn service_reply(query: &[u8], answer: Vec<u8>, direct: bool, protected_site: bool) -> Option<Vec<u8>> {
    if !direct && (unsigned_service_message(query)!=Some(true) || unsigned_service_message(&answer)!=Some(true)) {
        return Some(answer);
    }
    sanitize_service_answer(&answer,direct,protected_site)
}

pub(super) fn sanitize_service_answer(answer: &[u8], direct: bool, strip_ech: bool) -> Option<Vec<u8>> {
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
pub(crate) fn answer_addresses(answer: &[u8], query: &[u8]) -> Option<Vec<Ipv4Addr>> {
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

pub(crate) fn address_query(name: &str) -> Option<Vec<u8>> {
    let mut query = vec![0x51, 0x7a, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.trim_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 { return None; }
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0, 0, 1, 0, 1]);
    Some(query)
}

pub(super) fn answer_ttl(answer: &[u8]) -> Option<u32> {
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

pub(crate) fn needs_fallback(query: &[u8], reply: Option<&[u8]>) -> bool {
    let Some(reply) = reply else { return true };
    let Some(&flags) = reply.get(3) else { return true };
    flags & 0x0f == 3 || (question(query).is_some_and(|q| q.qtype == TYPE_A)
        && answer_addresses(reply, query).is_none_or(|addresses| addresses.is_empty()))
}

pub(super) fn strict_answer_addresses(answer: &[u8], query: &[u8]) -> Option<Vec<Ipv4Addr>> {
    let (_,end)=read_labels(query,12)?;
    let mut question=query.get(..end+4)?.to_vec(); question[6..12].fill(0);
    crate::on_demand::dns_addresses(answer,&question)?.iter().map(|ip|ip.parse().ok()).collect()
}

/// A protected name's answer lives at most this long in other caches, so
/// a better entry found after a block is used within a minute (§66.28).
pub(super) const PROTECTED_TTL: u32 = 60;

/// A plain NOERROR answer to an IN A `query` with these addresses.
pub(super) fn a_answer(query: &[u8], addrs: &[Ipv4Addr], ttl: u32) -> Option<Vec<u8>> {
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
