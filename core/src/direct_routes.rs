//! Routes that send the split's direct addresses out the physical
//! interface (DESIGN.md §26.5, §26.13, §28.1, §30.2; moved from Swift to
//! Rust in §32.10), kept in their own journal: intent is written before
//! mutation, confirmed ownership afterwards. Recovery runs —
//! on disconnect, at the next daemon start after a crash (this boot only:
//! routes do not survive a reboot) and by the reset tool. The first line
//! is "boot <id>", then one "<ip> <gateway>" per route; "<ip>" may be a
//! network "a.b.c.d/n" (the list's network rules), routed with -net.
//! Interrupted `install`/`retire` intents never authorise another deletion.
//!
//! Routes go through /sbin/route. Exclusive add cannot overwrite another
//! owner's route; a matching pre-existing route is borrowed, never deleted.
//! The one exception is a stranded route (§80): a static route on a physical
//! interface whose next hop is on none of the attached networks. It serves
//! nobody, so it is taken over (journaled, moved, read back) instead of
//! blocking the address until reboot.

pub(crate) mod table;
use crate::dns_forwarder::{cidr_range, ipv4};
use table::{Path as RoutePath, Table};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::net::Ipv4Addr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
#[cfg(test)]
use std::sync::Mutex;

pub fn is_network(value: &str) -> bool {
    let Some((ip, bits)) = value.split_once('/') else { return false };
    ipv4(ip).is_some() && bits.parse::<u32>().is_ok_and(|b| (1..=32).contains(&b))
}

fn is_entry(value: &str) -> bool {
    ipv4(value).is_some() || is_network(value)
}

/// DNS-learned gateway routes are for ordinary unicast, including RFC1918.
/// Control, link-local, multicast and reserved addresses retain native routing.
pub(crate) fn ordinary_unicast(ip: std::net::Ipv4Addr) -> bool {
    let first=ip.octets()[0]; first!=0 && first!=127 && first<224 && !ip.is_link_local()
}
pub(crate) fn assigned_ipv4() -> Option<HashSet<std::net::Ipv4Addr>> {
    let mut list=std::ptr::null_mut();
    if unsafe {libc::getifaddrs(&mut list)} != 0 {return None;}
    let mut own=HashSet::new(); let mut at=list;
    while !at.is_null() {
        let entry=unsafe{&*at}; at=entry.ifa_next;
        if !entry.ifa_addr.is_null() && unsafe{(*entry.ifa_addr).sa_family} as i32==libc::AF_INET {
            let addr=unsafe{&*(entry.ifa_addr as *const libc::sockaddr_in)};
            own.insert(std::net::Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr)));
        }
    }
    unsafe {libc::freeifaddrs(list)};
    Some(own)
}
fn gateway_entry(entry: &str, own: &HashSet<std::net::Ipv4Addr>) -> bool {
    if let Ok(ip)=entry.parse::<std::net::Ipv4Addr>() {return ordinary_unicast(ip)&&!own.contains(&ip);}
    let Some((lo,hi))=cidr_range(entry) else {return false};
    if lo==hi {return ordinary_unicast(lo.into())&&!own.contains(&lo.into());}
    ![(0x00000000,0x00ffffff),(0x7f000000,0x7fffffff),(0xa9fe0000,0xa9feffff),(0xe0000000,u32::MAX)]
        .iter().any(|(a,b)|lo>=*a &&hi<=*b)
}

/// Pure filter for attached physical IPv4 interfaces: keeps only physical cards
/// that are UP and excludes 169.254.0.0/16 link-local addresses.
pub(crate) fn attached_interfaces_from(
    entries: &[(String, bool, Ipv4Addr, Ipv4Addr)],
) -> Vec<(String, (u32, u32))> {
    let mut out = Vec::new();
    for (name, is_up, addr, mask) in entries {
        if !crate::physical_path::is_physical(name) || !*is_up {
            continue;
        }
        let a = u32::from(*addr);
        let m = u32::from(*mask);
        if a >> 16 == 0xA9FE {
            continue;
        }
        out.push((name.clone(), (a & m, (a & m) | !m)));
    }
    out
}

/// The IPv4 networks of every physical interface (physical_path) that is
/// up, 169.254 left out (no network yet).
pub fn attached_interfaces() -> Vec<(String, (u32, u32))> {
    let mut entries = Vec::new();
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return Vec::new();
    }
    let mut cursor = list;
    while !cursor.is_null() {
        let e = unsafe { &*cursor };
        cursor = e.ifa_next;
        if e.ifa_addr.is_null()
            || e.ifa_netmask.is_null()
            || unsafe { (*e.ifa_addr).sa_family } as i32 != libc::AF_INET
        {
            continue;
        }
        let name = unsafe { std::ffi::CStr::from_ptr(e.ifa_name) }
            .to_string_lossy()
            .into_owned();
        let is_up = e.ifa_flags & libc::IFF_UP as u32 != 0;
        let a = Ipv4Addr::from(u32::from_be(unsafe {
            (*(e.ifa_addr as *const libc::sockaddr_in)).sin_addr.s_addr
        }));
        let m = Ipv4Addr::from(u32::from_be(unsafe {
            (*(e.ifa_netmask as *const libc::sockaddr_in)).sin_addr.s_addr
        }));
        entries.push((name, is_up, a, m));
    }
    unsafe { libc::freeifaddrs(list) };
    attached_interfaces_from(&entries)
}

pub fn attached_networks() -> Vec<(u32, u32)> {
    attached_interfaces().into_iter().map(|(_, n)| n).collect()
}

fn is_local_private(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    ip.is_private() || (a == 198 && (b == 18 || b == 19))
}

/// Directly attached private subnets on routerless local VM/container interfaces
/// (`bridge*`, `vmenet*`, `vmnet*`), capped at `/16` (DESIGN §138, F-23).
pub(crate) fn local_vm_networks_from(
    entries: &[(String, Ipv4Addr, Ipv4Addr)],
    routed: &HashSet<String>,
) -> Vec<String> {
    let mut out = Vec::new();
    for (name, addr, mask) in entries {
        if !crate::physical_path::is_vm_network(name) || routed.contains(name) {
            continue;
        }
        let a = u32::from(*addr);
        if a >> 16 == 0xA9FE || addr.is_loopback() { continue; }
        let mut m = u32::from(*mask);
        if m == 0 { continue; }
        if m < 0xFFFF_0000 { m = 0xFFFF_0000; }
        let lo = a & m;
        let hi = lo | !m;
        let (first, last) = (Ipv4Addr::from(lo), Ipv4Addr::from(hi));
        if !is_local_private(first) || !is_local_private(last) { continue; }
        let bits = m.leading_ones();
        if bits < 16 { continue; }
        let cidr = format!("{first}/{bits}");
        if !out.contains(&cidr) { out.push(cidr); }
    }
    out
}

pub fn local_vm_networks() -> Vec<String> {
    let routed: HashSet<String> = crate::physical_path::services()
        .unwrap_or_default()
        .into_iter()
        .map(|s| s.interface)
        .collect();
    let mut entries = Vec::new();
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return Vec::new();
    }
    let mut cursor = list;
    while !cursor.is_null() {
        let e = unsafe { &*cursor };
        cursor = e.ifa_next;
        if e.ifa_flags & libc::IFF_UP as u32 == 0 || e.ifa_addr.is_null() || e.ifa_netmask.is_null()
            || unsafe { (*e.ifa_addr).sa_family } as i32 != libc::AF_INET
        {
            continue;
        }
        let name = unsafe { std::ffi::CStr::from_ptr(e.ifa_name) }.to_string_lossy().into_owned();
        let addr = Ipv4Addr::from(u32::from_be(unsafe { (*(e.ifa_addr as *const libc::sockaddr_in)).sin_addr.s_addr }));
        let mask = Ipv4Addr::from(u32::from_be(unsafe { (*(e.ifa_netmask as *const libc::sockaddr_in)).sin_addr.s_addr }));
        entries.push((name, addr, mask));
    }
    unsafe { libc::freeifaddrs(list) };
    local_vm_networks_from(&entries, &routed)
}

/// Which networks get a route via the physical gateway (§28.5): all but
/// those inside a network the Mac sits on (reached directly; a gateway
/// route would break that LAN). A wider network that merely contains it
/// IS routed: the connected one stays more specific. Every network the
/// Mac sits on counts (Wi-Fi and Ethernet both up, §30.2).
pub fn networks_to_route(networks: &[String], attached: &[(u32, u32)]) -> Vec<String> {
    networks
        .iter()
        .filter(|cidr| {
            if !is_network(cidr) || !gateway_entry(cidr,&HashSet::new()) {
                return false;
            }
            let Some((lo, hi)) = cidr_range(cidr) else { return false };
            !attached.iter().any(|a| lo >= a.0 && hi <= a.1)
        })
        .cloned()
        .collect()
}

/// Darwin route(8) prints a routing-socket error but can still exit zero.
/// Only its complete numeric success acknowledgement grants ownership.
fn acknowledged(args: &[&str], success: bool, stdout: &[u8], stderr: &[u8]) -> bool {
    if !success || !stderr.is_empty() { return false; }
    let (verb, kind, dest, tail) = match args {
        ["-n", verb @ ("add" | "change" | "delete"), kind @ ("-host" | "-net"), dest, rest @ ..] =>
            (*verb, &kind[1..], *dest, rest),
        // route(8) reports the default route as the network "default".
        ["-n", verb @ "change", "default", rest @ ..] => (*verb, "net", "default", rest),
        _ => return false,
    };
    let gateway = match tail {
        [] => String::new(),
        [via] | [via, "-ifa", _] => format!(": gateway {via}"),
        ["-interface", via, flags @ ..] if flags.iter().all(|flag| matches!(*flag, "-reject" | "-proto1" | "-proto2")) =>
            format!(": gateway {via}"),
        _ => return false,
    };
    let expected = format!("{verb} {kind} {dest}{gateway}\n");
    if stdout == expected.as_bytes() { return true; }
    // Darwin may terminate its IPv4 argv at the slash while building the
    // netmask and consequently print only the numeric network address.
    kind == "net" && dest.split_once('/').is_some_and(|(ip, _)|
        stdout == format!("{verb} net {ip}{gateway}\n").as_bytes())
}

pub(crate) fn route(args: &[&str]) -> i32 {
    route_in_scope(args, crate::network_log::RouteScope::Direct)
}

pub(crate) fn route_in_scope(args: &[&str], scope: crate::network_log::RouteScope) -> i32 {
    let mut command = Command::new(crate::child_io::system_tool("/sbin/route"));
    command.args(args).env("LC_ALL", "C");
    let output = crate::child_io::run_bounded(&mut command, None, std::time::Duration::from_secs(2));
    let accepted = output.as_ref().is_ok_and(|o| acknowledged(args, o.status.success(), &o.stdout, &o.stderr));
    crate::network_log::route_result(args, scope, accepted, &output);
    if accepted { 0 } else { -1 }
}

/// Takes one of our routes out. A network the Mac has meanwhile moved
/// onto (ours was there first, so the system could not put its own
/// interface route in) gets that interface route back.
fn delete_with(entry: &str, run: &dyn Fn(&[&str]) -> i32) -> bool {
    if !gateway_entry(entry,&HashSet::new()) {return true;}
    let Some(own)=assigned_ipv4() else {return false};
    if !gateway_entry(entry,&own) {return true;}
    if !is_network(entry) {
        return run(&["-n", "delete", "-host", entry]) == 0;
    }
    if run(&["-n", "delete", "-net", entry]) != 0 { return false; }
    if let Some(r) = cidr_range(entry) {
        if let Some((iface, _)) = attached_interfaces().into_iter().find(|(_, n)| *n == r) {
            run(&["-n", "add", "-net", entry, "-interface", &iface]);
        }
    }
    true
}


/// Parse the complete numeric IPv4 table. A failed read or unknown shape is
/// not evidence of absence; a default route is not a host route to this IP.
#[cfg(test)]
fn table_contains(text: &str, entry: &str) -> Option<bool> {
    Table::for_entry(text, entry)?.contains(entry)
}

pub(crate) fn kind(entry: &str) -> &'static str { if is_network(entry) { "-net" } else { "-host" } }

/// What an exclusive-add conflict may become. Apart from routes we installed
/// or took over, a route is borrowed (identical: used, never mutated),
/// stranded (its next hop is on no attached network, so it serves nobody:
/// taken over, §80) or foreign (left alone, the address waits and retries).
#[derive(Debug, PartialEq, Eq)]
enum Conflict { Borrow, TakeOver, Foreign }

fn conflict(table: Option<&Table>, entry: &str, gateway: &str, interface: Option<&str>, attached: &[(u32, u32)]) -> Conflict {
    let Some(table) = table else { return Conflict::Foreign };
    if table.path(entry, gateway, interface) == RoutePath::Matches { return Conflict::Borrow; }
    // Only once the new next hop is itself on an attached network: while
    // the Mac is between networks every route looks off-link.
    let live = ipv4(gateway).is_some_and(|next| attached.iter().any(|&(lo, hi)| lo <= next && next <= hi));
    if live && table.stranded(entry, attached) { Conflict::TakeOver } else { Conflict::Foreign }
}

#[derive(Default)]
struct Cleanup { retired: usize, pending: usize }
pub(crate) fn atomic_journal(journal: &Path, contents: &str) -> std::io::Result<()> {
    use std::io::Read;
    let mut random=[0;8]; fs::File::open("/dev/urandom")?.read_exact(&mut random)?;
    let suffix=random.iter().map(|v|format!("{v:02x}")).collect::<String>();
    let temporary=journal.with_extension(format!("retire-{suffix}"));
    let result=(|| {
        let mut file=fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&temporary)?;
        file.write_all(contents.as_bytes())?; file.sync_all()?; fs::rename(&temporary,journal)
    })();
    if result.is_err(){let _=fs::remove_file(&temporary);}
    result
}
#[cfg(test)]
fn undo_with(journal: &Path, no_routes: bool, remove: &dyn Fn(&str)->bool) -> Cleanup {
    let text=match fs::read_to_string(journal) {
        Ok(text)=>text, Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Cleanup::default(),
        Err(_)=>return Cleanup {retired:0,pending:1},
    };
    let mut result=Cleanup::default(); let mut kept=Vec::new();
    for line in text.lines().filter(|line|!line.is_empty()) {
        if line.starts_with("boot "){kept.push(line.to_owned());continue;}
        let fields:Vec<_>=line.split_whitespace().collect();
        let (intent,ip)=if fields.first()==Some(&"retire") || fields.first()==Some(&"install") {(true,fields.get(1).copied().unwrap_or(""))}else{(false,fields.first().copied().unwrap_or(""))};
        if !is_entry(ip){continue;}
        if no_routes || (!intent && remove(ip)) {result.retired+=1;}
        else {result.pending+=1;kept.push(line.to_owned());}
    }
    let persisted=if result.pending==0 {fs::remove_file(journal)} else {atomic_journal(journal,&(kept.join("\n")+"\n"))};
    if persisted.is_err(){result.pending=result.pending.max(1);}
    result
}
fn undo(journal:&Path,no_routes:bool)->Cleanup {
    let text=match fs::read_to_string(journal){Ok(text)=>text,Err(e)if e.kind()==std::io::ErrorKind::NotFound=>return Cleanup::default(),Err(_)=>return Cleanup{retired:0,pending:1}};
    let boot=text.lines().find_map(|line|line.strip_prefix("boot ")).unwrap_or("").to_owned();
    undo_with_routes(journal,&DirectRoutes::new_recovery(journal.to_owned(),boot,no_routes))
}
fn undo_with_routes(journal:&Path,recovery:&DirectRoutes)->Cleanup {
    let no_routes=recovery.skip_routes();
    let text=match fs::read_to_string(journal){Ok(text)=>text,Err(e)if e.kind()==std::io::ErrorKind::NotFound=>return Cleanup::default(),Err(_)=>return Cleanup{retired:0,pending:1}};
    let rows:Vec<_>=text.lines().filter_map(DirectRoutes::row).map(|(kind,entry,gateway)|(kind.to_owned(),entry.to_owned(),gateway.to_owned())).collect();
    let active:Vec<_>=rows.iter().filter(|(kind,_,_)|kind=="active").map(|(_,entry,gateway)|{
        recovery.state.lock().unwrap().active.insert(entry.clone(),OwnedRoute{gateway:gateway.clone(),interface:None,local_ip:None,owned:true,pending:None});entry.clone()
    }).collect();
    let _=recovery.remove(&active);
    // Interrupted install/retirement records have spent their mutation
    // authority. Only read-only proof retires them after a process restart,
    // with one exception: our recorded route stranded on a dead next hop
    // serves nobody and is deleted, then read back (§80).
    let current=fs::read_to_string(journal).unwrap_or_default();
    let own=assigned_ipv4();
    let snapshot=(!no_routes).then(||recovery.table());
    let parsed=snapshot.as_ref().filter(|s|s.ok).and_then(|s|Table::parse(&s.text));
    let attached=recovery.attached();
    let mut stranded=Vec::new();
    for (kind,entry,gateway) in current.lines().filter_map(DirectRoutes::row) {
        if kind=="active" {continue;}
        let native=!gateway_entry(entry,&HashSet::new()) || own.as_ref().is_some_and(|ips|!gateway_entry(entry,ips));
        let gone=no_routes||native||match parsed.as_ref() {
            Some(t) if t.stranded_on(entry,gateway,&attached) => {stranded.push(entry.to_owned());false}
            Some(t) => t.owned_signature(entry,gateway)==Some(false),
            None => false,
        };
        if gone {let mut state=recovery.state.lock().unwrap();state.retired.insert(entry.into());state.dirty=true;}
    }
    if !stranded.is_empty() {
        for entry in &stranded {delete_with(entry,&|args|recovery.command(args));}
        let after=recovery.table();
        let table=after.ok.then(||Table::parse(&after.text)).flatten();
        let mut state=recovery.state.lock().unwrap();
        for entry in stranded {
            if table.as_ref().and_then(|t|t.contains(&entry))==Some(false) {state.retired.insert(entry);state.dirty=true;}
        }
    }
    let _=recovery.reconcile_metadata();
    let remaining=match fs::read_to_string(journal){Ok(text)=>text.lines().filter_map(DirectRoutes::row).count(),Err(e)if e.kind()==std::io::ErrorKind::NotFound=>0,Err(_)=>1};
    if remaining==0 && recovery.forget_empty().is_err() {
        return Cleanup{retired:rows.len(),pending:1};
    }
    Cleanup{retired:rows.len().saturating_sub(remaining),pending:remaining}
}
fn cleanup_status(result: Cleanup) -> String {
    if result.pending>0 {format!("pending {}",result.pending)} else {format!("removed {}",result.retired)}
}

/// Daemon start: a journal from this boot is undone (its session died
/// with the previous daemon), one from another boot only dropped.
/// "none", "dropped" or "removed N". `boot` = this boot's id; unknown on
/// either side counts as another boot.
pub fn undo_at_start(journal: &Path, boot: Option<&str>, no_routes: bool) -> String {
    let Ok(text) = fs::read_to_string(journal) else { return "none".into() };
    let recorded = text.lines().next().and_then(|l| l.strip_prefix("boot ")).filter(|s| !s.is_empty());
    let current = matches!((recorded, boot), (Some(r), Some(b)) if r == b);
    if !current {
        let _ = fs::remove_file(journal);
        return "dropped".into();
    }
    cleanup_status(undo(journal,no_routes))
}

#[derive(Clone)]
struct OwnedRoute {
    gateway: String,
    interface: Option<String>,
    local_ip: Option<String>,
    owned: bool,
    // Change was acknowledged, but a complete readback is still pending.
    // Only this running owner remembers the acknowledgement.
    pending: Option<String>,
}
impl OwnedRoute {
    fn signature(&self) -> &str { self.pending.as_deref().unwrap_or(&self.gateway) }
}
#[derive(Default)]
struct RouteState { active:HashMap<String,OwnedRoute>, retired:HashSet<String>, dirty:bool }

pub struct DirectRoutes {
    journal:PathBuf, boot:String, no_routes:bool, state:crate::lock_order::OrderedMutex<RouteState>,
    #[cfg(test)]
    test_system:Mutex<Option<(Box<dyn Fn(&[&str])->i32+Send+Sync>,Box<dyn Fn()->crate::network_check::Output+Send+Sync>)>>,
    #[cfg(test)]
    writes_left:Mutex<Option<usize>>,
    #[cfg(test)]
    test_attached:Mutex<Option<Vec<(u32,u32)>>>,
    #[cfg(test)]
    test_local_ip:Mutex<Option<Box<dyn Fn(&str)->Option<Ipv4Addr>+Send+Sync>>>,
    #[cfg(test)]
    test_ifa_health:Mutex<Option<Box<dyn Fn(Ipv4Addr,Option<Ipv4Addr>,&str)->crate::route_owner::local_addr::RouteIfaHealth+Send+Sync>>>,
}
impl DirectRoutes {
    pub(crate) fn location(&self) -> (&Path, &str) { (&self.journal, &self.boot) }
    pub fn new(journal:PathBuf,boot:String,no_routes:bool)->Self {
        Self::with_rank(journal, boot, no_routes, crate::lock_order::LockRank::DirectRoutesState)
    }
    fn new_recovery(journal:PathBuf,boot:String,no_routes:bool)->Self {
        Self::with_rank(journal, boot, no_routes, crate::lock_order::LockRank::DirectRoutesRecoveryState)
    }
    fn with_rank(journal:PathBuf,boot:String,no_routes:bool,rank:crate::lock_order::LockRank)->Self {
        Self {journal,boot,no_routes,state:crate::lock_order::OrderedMutex::new(rank, RouteState::default()),
            #[cfg(test)] test_system:Mutex::new(None), #[cfg(test)] writes_left:Mutex::new(None),
            #[cfg(test)] test_attached:Mutex::new(None),
            #[cfg(test)] test_local_ip:Mutex::new(None),
            #[cfg(test)] test_ifa_health:Mutex::new(None)}
    }
    fn skip_routes(&self)->bool {
        #[cfg(test)] if self.test_system.lock().unwrap().is_some(){return false;}
        self.no_routes
    }
    fn command(&self,args:&[&str])->i32 {
        #[cfg(test)] if let Some((run,_))=&*self.test_system.lock().unwrap(){return run(args);}
        route(args)
    }
    fn table(&self)->crate::network_check::Output {
        #[cfg(test)] if let Some((_,read))=&*self.test_system.lock().unwrap(){return read();}
        crate::network_check::read_routes(std::time::Duration::from_millis(400))
    }
    fn attached(&self)->Vec<(u32,u32)> {
        // Fake kernels see no network unless a test attaches one.
        #[cfg(test)] if self.test_system.lock().unwrap().is_some(){return self.test_attached.lock().unwrap().clone().unwrap_or_default();}
        attached_networks()
    }
    /// The kernel access the path check shares with the journal (§81), so
    /// both read and write the routing table through one place.
    pub(crate) fn kernel_live(&self) -> bool { !self.skip_routes() }
    pub(crate) fn kernel_table(&self) -> crate::network_check::Output { self.table() }
    pub(crate) fn kernel_command(&self, args: &[&str]) -> bool { self.command(args) == 0 }
    pub(crate) fn kernel_attached(&self) -> Vec<(u32, u32)> { self.attached() }
    pub(crate) fn kernel_local_ip(&self, interface: &str, router: Option<&str>) -> Option<Ipv4Addr> {
        #[cfg(test)]
        if let Some(f) = &*self.test_local_ip.lock().unwrap() { return f(interface); }
        #[cfg(test)]
        if self.test_system.lock().unwrap().is_some() { return None; }
        let router_ip = router.and_then(|r| r.parse::<Ipv4Addr>().ok());
        crate::route_owner::local_addr::interface_ipv4_for_router(interface, router_ip)
    }
    pub(crate) fn kernel_route_ifa_stale(&self, ip: Ipv4Addr, interface: &str, router: Option<&str>) -> bool {
        #[cfg(test)]
        if let Some(f) = &*self.test_ifa_health.lock().unwrap() {
            let expected = self.kernel_local_ip(interface, router);
            return f(ip, expected, interface).needs_refresh();
        }
        #[cfg(test)]
        if self.test_system.lock().unwrap().is_some() { return false; }
        let _ = router;
        crate::route_owner::local_addr::check_route_ifa(ip, None, interface).needs_refresh()
    }
    fn ifa_snapshot(&self, interface: Option<&str>) -> Option<(Vec<Ipv4Addr>, crate::route_owner::local_addr::RouteIfaSnapshot)> {
        if self.skip_routes() { return None; }
        let iface = interface?;
        #[cfg(test)]
        if self.test_system.lock().unwrap().is_some() || self.test_ifa_health.lock().unwrap().is_some() {
            return None;
        }
        let live_ips = crate::route_owner::local_addr::interface_ipv4s(iface);
        let dump = crate::route_owner::local_addr::dump_route_ifas()?;
        Some((live_ips, dump))
    }
    fn route_ifa_healthy_with_snapshot(
        &self,
        entry: &str,
        #[cfg_attr(not(test), allow(unused_variables))] expected: Option<Ipv4Addr>,
        interface: Option<&str>,
        snapshot: Option<&(Vec<Ipv4Addr>, crate::route_owner::local_addr::RouteIfaSnapshot)>,
    ) -> bool {
        if self.skip_routes() { return true; }
        let Some(iface) = interface else { return true; };
        #[cfg(test)]
        if let Some(f) = &*self.test_ifa_health.lock().unwrap() {
            let Some(ip) = crate::route_owner::local_addr::probe_target_ip(entry) else { return true; };
            return !f(ip, expected, iface).needs_refresh();
        }
        #[cfg(test)]
        if self.test_system.lock().unwrap().is_some() { return true; }
        if let Some((live_ips, dump)) = snapshot {
            return !crate::route_owner::local_addr::check_entry_from_snapshot(entry, iface, live_ips, dump).needs_refresh();
        }
        true
    }
    #[cfg(test)]
    pub(crate) fn test_local_ip_hook(&self, f: Box<dyn Fn(&str)->Option<Ipv4Addr>+Send+Sync>) { *self.test_local_ip.lock().unwrap() = Some(f); }
    #[cfg(test)]
    pub(crate) fn test_ifa_health_hook(&self, f: Box<dyn Fn(Ipv4Addr,Option<Ipv4Addr>,&str)->crate::route_owner::local_addr::RouteIfaHealth+Send+Sync>) { *self.test_ifa_health.lock().unwrap() = Some(f); }
    #[cfg(test)]
    pub(crate) fn test_attached_networks(&self,networks:Vec<(u32,u32)>){*self.test_attached.lock().unwrap()=Some(networks);}
    #[cfg(test)]
    pub(crate) fn test_commands(&self,run:Box<dyn Fn(&[&str])->i32+Send+Sync>,table:crate::network_check::Output){*self.test_system.lock().unwrap()=Some((run,Box::new(move || table.clone())));}
    #[cfg(test)]
    pub(crate) fn test_route_table(&self, run: Box<dyn Fn(&[&str])->i32+Send+Sync>, read: Box<dyn Fn()->crate::network_check::Output+Send+Sync>) {
        *self.test_system.lock().unwrap() = Some((run, read));
    }
    fn write(&self,text:&str)->std::io::Result<()> {
        #[cfg(test)] {
            let mut left=self.writes_left.lock().unwrap();
            if let Some(n)=left.as_mut(){if *n==0{return Err(std::io::Error::other("injected journal write failure"));}*n-=1;}
        }
        atomic_journal(&self.journal,text)
    }
    fn rows(&self)->std::io::Result<Vec<String>> {
        if self.shared_ledger() { return crate::route_owner::current_rows(&self.journal, &self.boot); }
        match fs::read_to_string(&self.journal){Ok(s)=>Ok(s.lines().filter(|s|!s.is_empty()).map(str::to_owned).collect()),
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(vec![format!("boot {}",self.boot)]),Err(e)=>Err(e)}
    }
    fn shared_ledger(&self) -> bool {
        self.journal.file_name().is_some_and(|name| name == crate::route_owner::LEDGER)
    }
    fn ledger_lock(&self) -> std::io::Result<Option<fs::File>> {
        if !self.shared_ledger() { return Ok(None); }
        crate::route_owner::lock(self.journal.parent().ok_or_else(|| std::io::Error::other("missing route ledger directory"))?).map(Some)
    }
    fn forget_empty(&self) -> std::io::Result<()> {
        let _lock = self.ledger_lock()?;
        if self.shared_ledger() && self.rows()?.len() > 1 { return Ok(()); }
        match fs::remove_file(&self.journal) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            result => result,
        }
    }
    pub(crate) fn row(line:&str)->Option<(&str,&str,&str)> {
        let mut fields=line.split_whitespace();let first=fields.next()?;
        if first=="boot"{return None;}
        let (kind,entry)=if first=="retire"||first=="install"{(first,fields.next()?)}else{("active",first)};
        let gateway=fields.next()?;
        (is_entry(entry)&&ipv4(gateway).is_some()).then_some((kind,entry,gateway))
    }
    fn intent(&self,entries:&[(String,String)],kind:&str)->std::io::Result<()> {
        let mut rows=self.rows()?;
        rows.retain(|line|!Self::row(line).is_some_and(|(_,entry,_)|entries.iter().any(|(e,_)|e==entry)));
        rows.extend(entries.iter().map(|(entry,gateway)|format!("{kind} {entry} {gateway}")));
        self.write(&(rows.join("\n")+"\n"))
    }
    fn flush(&self,state:&mut RouteState)->bool {
        if !state.dirty{return true;}
        let Ok(rows)=self.rows() else {return false;};
        let mut rendered=Vec::new();
        for line in rows {
            if let Some((_,entry,_))=Self::row(&line) {
                if state.retired.contains(entry){continue;}
                if let Some(active)=state.active.get(entry) {
                    if let Some(next) = &active.pending { rendered.push(format!("install {entry} {next}")); }
                    else if active.owned {
                        match (&active.interface, &active.local_ip) {
                            (Some(iface), Some(local)) => rendered.push(format!("{entry} {} {iface} {local}", active.gateway)),
                            _ => rendered.push(format!("{entry} {}", active.gateway)),
                        }
                    }
                    continue;
                }
            }
            rendered.push(line);
        }
        if self.write(&(rendered.join("\n")+"\n")).is_err(){return false;}
        state.retired.clear();state.dirty=false;true
    }
    pub fn reconcile_metadata(&self)->bool {
        let mut state = self.state.lock().unwrap();
        if !state.dirty { return true; }
        let Ok(_lock) = self.ledger_lock() else { return false; };
        self.flush(&mut state)
    }
    pub fn add(&self, entries: &[String], gateway: &str) -> bool {
        self.add_via(entries, gateway, None)
    }

    /// Exclusive adds in bounded groups (§80): intents, commands, one table
    /// read for the group's conflicts, then the journal. A process killed
    /// mid-way spends the authority of at most one group.
    pub(crate) fn add_via(&self, entries: &[String], gateway: &str, interface: Option<&str>) -> bool {
        let mut state=self.state.lock().unwrap();
        let Ok(_lock) = self.ledger_lock() else { return false; };
        if !self.flush(&mut state){return false;}
        let Some(own)=assigned_ipv4() else{return false;};
        let tunnel_gateway = if self.shared_ledger() {
            let Ok(rows) = self.rows() else { return false; };
            let Ok(ip) = crate::route_owner::direct_gateway(&rows, gateway, interface) else { return false; };
            ip
        } else { None };
        let fresh:Vec<_>=entries.iter().filter(|e|is_entry(e)&&gateway_entry(e,&own)&&!state.active.contains_key(*e)
            && !tunnel_gateway.is_some_and(|gateway| e.split('/').next().is_some_and(|ip| ip.parse() == Ok(gateway))
                && (!is_network(e) || e.ends_with("/32"))))
            .cloned().map(|e|(e,gateway.to_owned())).collect();
        if fresh.is_empty(){return true;}if ipv4(gateway).is_none(){return false;}
        let cur_local = interface.and_then(|iface| self.kernel_local_ip(iface, Some(gateway)));
        let cur_local_s = cur_local.map(|ip| ip.to_string());
        let iface_s = interface.map(str::to_owned);
        let mut ok = true;
        let mut attached = None;
        for group in fresh.chunks(32) {
            let _audit = crate::network_log::RouteBatch::begin(crate::network_log::RouteScope::Direct);
            if self.intent(group,"install").is_err(){return false;}
            let mut conflicts = Vec::new();
            for (entry, _) in group {
                let added = self.skip_routes() || match &cur_local_s {
                    Some(lip) => self.command(&["-n", "add", kind(entry), entry, gateway, "-ifa", lip]) == 0,
                    None => self.command(&["-n", "add", kind(entry), entry, gateway]) == 0,
                };
                if added {
                    state.active.insert(entry.clone(), OwnedRoute {
                        gateway: gateway.into(), interface: iface_s.clone(), local_ip: cur_local_s.clone(),
                        owned: true, pending: None,
                    });
                } else {
                    conflicts.push(entry);
                }
            }
            if !conflicts.is_empty() {
                let output = self.table();
                let table = output.ok.then(|| Table::parse(&output.text)).flatten();
                let ifa_snap = self.ifa_snapshot(interface);
                let attached = attached.get_or_insert_with(|| self.attached());
                let mut moved = Vec::new();
                for entry in conflicts {
                    let observed = conflict(table.as_ref(), entry, gateway, interface, attached);
                    if !self.skip_routes() {
                        crate::network_guard::log(&format!("[route] add conflict destination={entry} result={observed:?}"));
                    }
                    match observed {
                        Conflict::Borrow => {
                            if self.route_ifa_healthy_with_snapshot(entry, cur_local, interface, ifa_snap.as_ref()) {
                                state.active.insert(entry.clone(), OwnedRoute {
                                    gateway: gateway.into(), interface: iface_s.clone(), local_ip: cur_local_s.clone(),
                                    owned: false, pending: None,
                                });
                            } else {
                                let changed = match &cur_local_s {
                                    Some(lip) => self.command(&["-n", "change", kind(entry), entry, gateway, "-ifa", lip]) == 0,
                                    None => self.command(&["-n", "change", kind(entry), entry, gateway]) == 0,
                                };
                                if changed { moved.push(entry); } else { ok = false; }
                            }
                        }
                        // The journal already holds this entry's install intent.
                        Conflict::TakeOver => {
                            let changed = match &cur_local_s {
                                Some(lip) => self.command(&["-n", "change", kind(entry), entry, gateway, "-ifa", lip]) == 0,
                                None => self.command(&["-n", "change", kind(entry), entry, gateway]) == 0,
                            };
                            if changed { moved.push(entry); } else { ok = false; }
                        }
                        Conflict::Foreign => ok = false,
                    }
                }
                if !moved.is_empty() {
                    // XNU can silently keep stale `rt_ifa` after `route change -ifa`.
                    // Recheck with one NET_RT_DUMP snapshot and fall back to delete+add
                    // (matching `repoint_entries`) before confirming ownership.
                    if !self.skip_routes() {
                        let check_ifa = self.ifa_snapshot(interface);
                        for &entry in &moved {
                            if !self.route_ifa_healthy_with_snapshot(entry, cur_local, interface, check_ifa.as_ref()) {
                                let _ = self.command(&["-n", "delete", kind(entry), entry]);
                                let _ = match &cur_local_s {
                                    Some(lip) => self.command(&["-n", "add", kind(entry), entry, gateway, "-ifa", lip]),
                                    None => self.command(&["-n", "add", kind(entry), entry, gateway]),
                                };
                            }
                        }
                    }
                    let output = self.table();
                    let table = output.ok.then(|| Table::parse(&output.text)).flatten();
                    let after_ifa = (!self.skip_routes()).then(|| self.ifa_snapshot(interface)).flatten();
                    for entry in moved {
                        // Acknowledged: ours from now on. An unconfirmed readback
                        // keeps the install intent until the next drift check.
                        let table_ok = self.skip_routes()
                            || table.as_ref().is_some_and(|t| t.path(entry, gateway, interface) == RoutePath::Matches);
                        let ifa_ok = self.skip_routes()
                            || self.route_ifa_healthy_with_snapshot(entry, cur_local, interface, after_ifa.as_ref());
                        let confirmed = table_ok && ifa_ok;
                        state.active.insert(entry.clone(), OwnedRoute {
                            gateway: gateway.into(), interface: iface_s.clone(), local_ip: cur_local_s.clone(),
                            owned: true, pending: (!confirmed).then(|| gateway.to_owned()),
                        });
                        ok &= confirmed;
                    }
                }
            }
            state.dirty = true;
            // Failed installs retain a consumed intent, not delete authority. They
            // are removed from the journal without touching any existing route.
            for (entry,_) in group {if !state.active.contains_key(entry){state.retired.insert(entry.clone());}}
            if !self.flush(&mut state){return false;}
        }
        ok
    }
    pub fn repoint(&self, gateway: &str) -> bool { self.repoint_via(gateway, None) }

    pub(crate) fn repoint_via(&self, gateway: &str, interface: Option<&str>) -> bool {
        let entries = match interface {
            Some(iface) if !self.skip_routes() => match self.drift(gateway, iface) {
                Some(stale) => stale,
                None => return false,
            },
            _ => self.tracked_targets(),
        };
        self.repoint_entries(&entries, gateway, interface)
    }

    /// A single indexed read for an already-active session. Unknown or
    /// truncated snapshots cannot authorize a mutation.
    pub(crate) fn drift(&self, gateway: &str, interface: &str) -> Option<Vec<String>> {
        let state = self.state.lock().unwrap();
        if state.active.is_empty() || self.skip_routes() { return Some(Vec::new()); }
        let output = self.table();
        let table = output.ok.then(|| Table::parse(&output.text)).flatten()?;
        let cur_local = self.kernel_local_ip(interface, Some(gateway));
        let cur_local_s = cur_local.map(|ip| ip.to_string());
        // One NET_RT_DUMP snapshot for the entire direct-route set: O(1) per entry, zero sockets.
        let ifa_snap = self.ifa_snapshot(Some(interface));
        Some(state.active.iter().filter(|(entry, tracked)| {
            tracked.pending.is_some()
                || tracked.gateway != gateway
                || tracked.interface.as_deref().is_some_and(|iface| iface != interface)
                || (cur_local_s.is_some() && tracked.local_ip.as_deref() != cur_local_s.as_deref())
                || table.path(entry, gateway, Some(interface)) != RoutePath::Matches
                || !self.route_ifa_healthy_with_snapshot(entry, cur_local, Some(interface), ifa_snap.as_ref())
        }).map(|(entry, _)| entry.clone()).collect())
    }

    /// Recheck ownership immediately before each mutation. Record only a
    /// bounded group of intents, so a crash cannot consume the authority of
    /// hundreds of entries that have not even been processed.
    ///
    /// Each entry has its own result (§134.2): one that does not end up on
    /// the wanted path is withdrawn, which leaves its address to the normal
    /// adding with its own backoff, and the others are done. False means the
    /// table or the ledger could not be read or written: nothing is known.
    pub(crate) fn repoint_entries(&self, entries: &[String], gateway: &str, interface: Option<&str>) -> bool {
        if entries.is_empty() { return self.reconcile_metadata(); }
        let mut state = self.state.lock().unwrap();
        let Ok(_lock) = self.ledger_lock() else { return false; };
        if self.shared_ledger() && self.rows().and_then(|rows| crate::route_owner::direct_gateway(&rows, gateway, interface)).is_err() {
            return false;
        }
        if ipv4(gateway).is_none() || !self.flush(&mut state) { return false; }
        let Some(own) = assigned_ipv4() else { return false; };
        let cur_local = interface.and_then(|iface| self.kernel_local_ip(iface, Some(gateway)));
        let cur_local_s = cur_local.map(|ip| ip.to_string());
        let iface_s = interface.map(str::to_owned);
        let mut ok = true;
        let mut astray = Vec::new();
        for chunk in entries.chunks(32) {
            let _audit = crate::network_log::RouteBatch::begin(crate::network_log::RouteScope::Direct);
            let mut changes = Vec::new();
            for entry in chunk {
                let Some(tracked) = state.active.get(entry) else { continue; };
                if !tracked.owned {
                    state.active.remove(entry);
                } else if gateway_entry(entry, &own) {
                    changes.push((entry.clone(), gateway.to_owned()));
                }
            }
            if changes.is_empty() { continue; }
            if self.intent(&changes, "install").is_err() { return false; }
            // One read per bounded group, after its intents are durable and
            // before any of its mutations: never one netstat per route (§80).
            let before = (!self.skip_routes()).then(|| self.table());
            let mut attached = None;
            let before = before.as_ref().map(|output| output.ok.then(|| Table::parse(&output.text)).flatten());
            let mut moved = Vec::new();
            for (entry, _) in &changes {
                let prior = state.active[entry].signature();
                // Our signature, live or stranded on the old network's next hop.
                let owner = match &before { None => Some(true), Some(table) => table.as_ref()
                    .and_then(|t| t.retirable(entry, prior, attached.get_or_insert_with(|| self.attached()))) };
                match owner {
                    Some(false) => {
                        // Missing or replaced. Normal reconciliation may add
                        // exclusively, or borrow a matching existing route.
                        state.active.remove(entry);
                        state.retired.insert(entry.clone());
                    }
                    Some(true) => {
                        if !self.skip_routes() {
                            // Prefer in-place `-ifa` replacement; batch-check via
                            // NET_RT_DUMP after the chunk and fall back to delete+add
                            // only for entries where the kernel kept stale `rt_ifa`.
                            match &cur_local_s {
                                Some(lip) => { self.command(&["-n", "change", kind(entry), entry, gateway, "-ifa", lip]); }
                                None => { self.command(&["-n", "change", kind(entry), entry, gateway]); }
                            }
                        }
                        moved.push(entry);
                    }
                    None if before.as_ref().is_some_and(|table| table.is_some()) => {
                        // Two routes to it: neither ours to touch nor to rely on.
                        state.active.get_mut(entry).unwrap().pending = Some(gateway.into());
                    }
                    None => ok = false,
                }
            }
            if !moved.is_empty() {
                if !self.skip_routes() {
                    let mid_ifa = self.ifa_snapshot(interface);
                    let mut fell_back = false;
                    for entry in &moved {
                        if !self.route_ifa_healthy_with_snapshot(entry, cur_local, interface, mid_ifa.as_ref()) {
                            delete_with(entry, &|args| self.command(args));
                            match &cur_local_s {
                                Some(lip) => { self.command(&["-n", "add", kind(entry), entry, gateway, "-ifa", lip]); }
                                None => { self.command(&["-n", "add", kind(entry), entry, gateway]); }
                            }
                            fell_back = true;
                        }
                    }
                    let _ = fell_back;
                }
                let snapshot = (!self.skip_routes()).then(|| self.table());
                let table = snapshot.as_ref().filter(|s| s.ok).and_then(|s| Table::parse(&s.text));
                let after_ifa = self.ifa_snapshot(interface);
                for entry in moved {
                    let tracked = state.active.get_mut(entry).unwrap();
                    let table_ok = self.skip_routes() || table.as_ref().is_some_and(|t| t.path(entry, gateway, interface) == RoutePath::Matches);
                    let ifa_ok = self.skip_routes() || self.route_ifa_healthy_with_snapshot(entry, cur_local, interface, after_ifa.as_ref());
                    if table_ok && ifa_ok {
                        tracked.gateway = gateway.into();
                        tracked.interface = iface_s.clone();
                        tracked.local_ip = cur_local_s.clone();
                        tracked.pending = None;
                    } else if let Some(table) = &table {
                        // Still on the old router, or on another card than the
                        // network's. Until it is gone nothing may count on it.
                        if table.path(entry, &tracked.gateway, None) != RoutePath::Matches { tracked.gateway = gateway.into(); }
                        tracked.pending = Some(tracked.gateway.clone());
                        astray.push(entry.clone());
                    } else {
                        // Persist an intent: neither old nor new is proven.
                        tracked.pending = Some(gateway.into());
                        ok = false;
                    }
                }
            }
            state.dirty = true;
            if !self.flush(&mut state) { return false; }
        }
        drop(_lock);
        drop(state);
        if !astray.is_empty() {
            let gone = self.remove(&astray);
            crate::network_guard::log(&format!("[route] withdraw astray count={} interface={} confirmed={gone}",
                astray.len(), interface.unwrap_or("-")));
        }
        ok
    }
    /// Bounded groups like repoint: a process killed mid-cleanup strands at
    /// most one group of spent retirement intents, and the routing table is
    /// read once per group instead of once per route (§80).
    pub fn remove(&self,entries:&[String])->bool {
        let mut state=self.state.lock().unwrap();
        if entries.is_empty() && !state.dirty { return true; }
        let Ok(_lock) = self.ledger_lock() else { return false; };
        if !self.flush(&mut state){return false;}
        let targets:Vec<_>=entries.iter().filter_map(|e|state.active.get(e).map(|r|(e.clone(),r.clone()))).collect();
        let mut ok=true;
        for chunk in targets.chunks(32) {
            let _audit = crate::network_log::RouteBatch::begin(crate::network_log::RouteScope::Direct);
            let owned:Vec<_>=chunk.iter().filter(|(_,r)|r.owned).map(|(e,r)|(e.clone(),r.gateway.clone())).collect();
            if !owned.is_empty()&&self.intent(&owned,"retire").is_err(){return false;}
            let live=!owned.is_empty()&&!self.skip_routes();
            let before=live.then(||self.table());
            let table=before.as_ref().and_then(|output|output.ok.then(||Table::parse(&output.text)).flatten());
            let mut unconfirmed=Vec::new();
            let mut attached=None;
            for (entry,route) in chunk {
                let completed=if !route.owned||self.skip_routes(){true}else{
                    match table.as_ref().and_then(|t|t.retirable(entry,route.signature(),attached.get_or_insert_with(||self.attached()))) {
                        Some(false)=>true,
                        Some(true)=>if delete_with(entry,&|args|self.command(args)){true}else{unconfirmed.push(entry);continue;},
                        None=>false,
                    }
                };
                if completed{state.active.remove(entry);state.retired.insert(entry.clone());}else{ok=false;}
            }
            if !unconfirmed.is_empty() {
                let after=self.table();
                let table=after.ok.then(||Table::parse(&after.text)).flatten();
                for entry in unconfirmed {
                    if table.as_ref().and_then(|t|t.contains(entry))==Some(false){state.active.remove(entry);state.retired.insert(entry.clone());}else{ok=false;}
                }
            }
            state.dirty=true;
            if !self.flush(&mut state){return false;}
        }
        self.flush(&mut state)&&ok
    }
    /// Entries of ours that are not where they should be and would not go.
    pub(crate) fn astray(&self) -> Vec<String> {
        self.state.lock().unwrap().active.iter().filter(|(_, row)| row.pending.is_some()).map(|(entry, _)| entry.clone()).collect()
    }
    pub(crate) fn tracked_targets(&self) -> Vec<String> { self.state.lock().unwrap().active.keys().cloned().collect() }
    pub fn addresses(&self) -> Vec<String> {
        self.state.lock().unwrap().active.iter().filter(|(_, row)| row.pending.is_none()).map(|(ip, _)| ip.clone()).collect()
    }
    pub fn contains_address(&self,address:&str)->bool {self.state.lock().unwrap().active.contains_key(address)}
    pub fn managed_addresses(&self)->Vec<String>{let state=self.state.lock().unwrap();state.active.keys().chain(state.retired.iter()).cloned().collect()}
    pub fn remove_all(&self)->bool {
        // Live memory knows which mutations completed even if the final
        // journal update failed. Resolve it before reconstructing recovery.
        if !self.remove(&self.tracked_targets()) { return false; }
        if !self.reconcile_metadata() { return false; }
        let mut state=self.state.lock().unwrap();
        #[cfg(test)] let fake=self.test_system.lock().unwrap().is_some();
        #[cfg(not(test))] let fake=false;
        let result=undo(&self.journal,self.no_routes||fake);
        if result.pending==0{state.active.clear();}else if let Ok(text)=fs::read_to_string(&self.journal){
            let pending:HashSet<_>=text.lines().filter_map(Self::row).map(|(_,e,_)|e.to_owned()).collect();
            state.active.retain(|e,_|pending.contains(e));
        }
        result.pending==0
    }
}

#[cfg(test)]
pub(crate) fn set_test_journal_write_budget(routes:&DirectRoutes,budget:Option<usize>) {
    *routes.writes_left.lock().unwrap()=budget;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ac-routes-{}-{}", name, std::process::id()));
        let _ = fs::create_dir_all(&dir);
        dir.join("direct-routes")
    }

    /// A small kernel routing table behind the fake `route` and `netstat`.
    #[derive(Default)]
    struct Kernel { routes: std::collections::BTreeMap<String,(String,&'static str,&'static str)>, reads: usize, retire_rows_seen: usize }
    type Shared = std::sync::Arc<Mutex<Kernel>>;
    fn kernel(rows: &[(&str,&str,&'static str,&'static str)]) -> Shared {
        let k=Kernel{routes:rows.iter().map(|(d,g,f,i)|(d.to_string(),(g.to_string(),*f,*i))).collect(),..Default::default()};
        std::sync::Arc::new(Mutex::new(k))
    }
    fn attach(routes: &DirectRoutes, k: &Shared, journal: Option<PathBuf>) {
        let (run,read)=(k.clone(),k.clone());
        routes.test_route_table(Box::new(move |args| {
            let mut k=run.lock().unwrap();
            if let Some(j)=&journal { let rows=fs::read_to_string(j).unwrap_or_default().lines().filter(|l|l.starts_with("retire ")).count(); k.retire_rows_seen=k.retire_rows_seen.max(rows); }
            match args {
                ["-n","add",_,dst,gw] => if k.routes.contains_key(*dst) {1} else {k.routes.insert(dst.to_string(),(gw.to_string(),"UGHS","en0"));0},
                ["-n","change",_,dst,gw] => match k.routes.get_mut(*dst) { Some(r)=>{r.0=gw.to_string();r.1="UGHS";0}, None=>1 },
                ["-n","delete",_,dst] => if k.routes.remove(*dst).is_some() {0} else {1},
                _ => 1,
            }
        }), Box::new(move || {
            let mut k=read.lock().unwrap(); k.reads+=1;
            let mut text="Destination Gateway Flags Netif Expire\n".to_string();
            for (d,(g,f,i)) in &k.routes { text.push_str(&format!("{d} {g} {f} {i}\n")); }
            crate::network_check::Output{ok:true,text}
        }));
    }
    const HOME: (u32,u32) = (0xC633_6400, 0xC633_64FF); // 198.51.100.0/24

    #[test]
    fn a_route_stranded_on_the_old_network_is_taken_over_then_removed_with_the_session() {
        let journal=temp("stranded-takeover");let routes=DirectRoutes::new(journal.clone(),"B1".into(),false);
        // Left over from a previous process: static, on Wi-Fi, next hop on the office network.
        let k=kernel(&[("203.0.113.9","192.0.2.1","UGHS","en0"),("203.0.113.10","192.0.2.1","UGHS","utun4"),
                       ("203.0.113.11","198.51.100.7","UGHS","en0"),("203.0.113.12","192.0.2.1","UGH","en0")]);
        attach(&routes,&k,None);
        let wanted:Vec<String>=["203.0.113.9","203.0.113.10","203.0.113.11","203.0.113.12"].map(String::from).to_vec();
        // Between networks (nothing attached) nothing is taken over.
        assert!(!routes.add_via(&wanted,"198.51.100.1",Some("en0")));
        assert!(routes.addresses().is_empty());
        routes.test_attached_networks(vec![HOME]);
        assert!(!routes.add_via(&wanted,"198.51.100.1",Some("en0")),"tunnel, live and dynamic routes stay foreign");
        assert_eq!(routes.addresses(),vec!["203.0.113.9"]);
        assert_eq!(k.lock().unwrap().routes["203.0.113.9"].0,"198.51.100.1");
        for (dst,gw) in [("203.0.113.10","192.0.2.1"),("203.0.113.11","198.51.100.7"),("203.0.113.12","192.0.2.1")] {
            assert_eq!(k.lock().unwrap().routes[dst].0,gw,"{dst} must not be touched");
        }
        assert_eq!(fs::read_to_string(&journal).unwrap(),"boot B1\n203.0.113.9 198.51.100.1\n");
        assert!(routes.remove_all());
        let k=k.lock().unwrap();
        assert!(!k.routes.contains_key("203.0.113.9"),"a route we took over leaves with the session");
        assert_eq!(k.routes.len(),3);
        fs::remove_dir_all(journal.parent().unwrap()).unwrap();
    }

    #[test]
    fn cleanup_and_repoint_read_the_table_once_per_group_and_strand_at_most_one_group() {
        let journal=temp("bounded-groups");let routes=DirectRoutes::new(journal.clone(),"B1".into(),false);
        let k=kernel(&[]);attach(&routes,&k,Some(journal.clone()));
        let entries:Vec<String>=(1..=100).map(|n|format!("203.0.113.{n}")).collect();
        assert!(routes.add_via(&entries,"192.0.2.1",Some("en0")));
        assert_eq!(k.lock().unwrap().reads,0,"clean adds need no table read");
        // The office network's next hop is gone; the home router is attached.
        routes.test_attached_networks(vec![HOME]);
        k.lock().unwrap().reads=0;
        assert!(routes.repoint_entries(&entries,"198.51.100.1",Some("en0")));
        assert_eq!(k.lock().unwrap().reads,8,"one ownership read and one readback per group of 32");
        k.lock().unwrap().reads=0;
        assert!(routes.remove_all());
        let k=k.lock().unwrap();
        assert!(k.routes.is_empty());
        assert!(k.reads<=5,"{} reads for 100 routes",k.reads);
        assert!(k.retire_rows_seen<=32,"{} retirement intents outstanding at once",k.retire_rows_seen);
        drop(k);fs::remove_dir_all(journal.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_restart_deletes_only_our_own_leftovers_stranded_on_a_dead_next_hop() {
        let journal=temp("stranded-restart");
        fs::write(&journal,"boot B1\nretire 203.0.113.9 192.0.2.1\ninstall 203.0.113.10 192.0.2.1\nretire 203.0.113.11 198.51.100.1\nretire 203.0.113.12 192.0.2.1\n").unwrap();
        let routes=DirectRoutes::new(journal.clone(),"B1".into(),false);
        // .9: ours, stranded (lost "U" with its network); .10: ours, stranded;
        // .11: ours but live on this network; .12: a different next hop now.
        let k=kernel(&[("203.0.113.9","192.0.2.1","GHS","en0"),("203.0.113.10","192.0.2.1","UGHS","en0"),
                       ("203.0.113.11","198.51.100.1","UGHS","en0"),("203.0.113.12","192.0.2.2","UGHS","en0")]);
        attach(&routes,&k,None);routes.test_attached_networks(vec![HOME]);
        let recovery=|journal:&Path|{
            // undo() builds its own instance; give it the same fake kernel.
            let text=fs::read_to_string(journal).unwrap();let boot=text.lines().next().unwrap()[5..].to_owned();
            let r=DirectRoutes::new(journal.to_owned(),boot,false);attach(&r,&k,None);r.test_attached_networks(vec![HOME]);r
        };
        let result=undo_with_routes(&journal,&recovery(&journal));
        let left:Vec<_>=k.lock().unwrap().routes.keys().cloned().collect();
        assert_eq!(left,vec!["203.0.113.11","203.0.113.12"]);
        assert_eq!(result.pending,1,"the live one keeps its spent intent");
        let text=fs::read_to_string(&journal).unwrap();
        assert!(text.contains("retire 203.0.113.11 ") && !text.contains("203.0.113.12") && !text.contains("203.0.113.9 "));
        drop(routes);fs::remove_dir_all(journal.parent().unwrap()).unwrap();
    }

    #[test]
    fn journal_first_and_undo() {
        let j = temp("undo");
        let r = DirectRoutes::new(j.clone(), "B1".into(), true);
        r.add(&["203.0.113.9".into(), "bad".into(), "198.51.100.0/24".into()], "192.168.1.1");
        r.add(&["203.0.113.9".into()], "192.168.1.1");
        let text = fs::read_to_string(&j).unwrap();
        assert_eq!(text, "boot B1\n203.0.113.9 192.168.1.1\n198.51.100.0/24 192.168.1.1\n");
        let mut a = r.addresses();
        a.sort();
        assert_eq!(a, vec!["198.51.100.0/24", "203.0.113.9"]);
        r.add(&["203.0.113.10".into()], "not-an-ip");
        assert_eq!(r.addresses().len(), 2, "no gateway, no route");
        r.remove(&["203.0.113.9".into()]);
        assert_eq!(r.addresses(), vec!["198.51.100.0/24"]);
        assert!(!fs::read_to_string(&j).unwrap().contains("203.0.113.9"), "removed routes must leave the journal too");
        r.remove_all();
        assert!(!j.exists() && r.addresses().is_empty());
    }

    #[test]
    fn completed_delete_with_failed_retirement_never_replays_a_delete() {
        let journal=temp("retirement-transaction");
        let calls=std::sync::Arc::new(Mutex::new(0));let count=calls.clone();
        let routes=DirectRoutes::new(journal.clone(),"B1".into(),false);
        routes.test_commands(Box::new(move |args|{if args.contains(&"delete"){*count.lock().unwrap()+=1;}0}),crate::network_check::Output{ok:true,text:"Destination Gateway Flags Netif Expire\n203.0.113.9 192.168.1.1 UGHS en0\n".into()});
        assert!(routes.add(&["203.0.113.9".into()],"192.168.1.1"));
        *routes.writes_left.lock().unwrap()=Some(1); // intent is durable; final retirement fails
        assert!(!routes.remove(&["203.0.113.9".into()]));
        assert_eq!(*calls.lock().unwrap(),1);assert!(routes.addresses().is_empty());
        assert!(fs::read_to_string(&journal).unwrap().contains("retire 203.0.113.9"));
        assert!(!routes.remove_all());assert_eq!(*calls.lock().unwrap(),1);
        *routes.writes_left.lock().unwrap()=None;
        assert!(routes.remove(&["203.0.113.9".into()]));
        assert_eq!(*calls.lock().unwrap(),1,"a successor route must not be deleted");
        let mut replay=0;
        let _=undo_with(&journal,false,&|_|{false});
        // A durable interrupted intent never invokes a delete callback.
        fs::write(&journal,"boot B1\nretire 203.0.113.9 192.168.1.1\n").unwrap();
        let replay_count=Mutex::new(&mut replay);
        let outcome=undo_with(&journal,false,&|_|{**replay_count.lock().unwrap()+=1;true});
        assert_eq!(outcome.pending,1);assert_eq!(replay,0);
        fs::remove_dir_all(journal.parent().unwrap()).unwrap();
    }

    #[test]
    fn darwin_kernel_errors_do_not_grant_ownership_even_with_zero_exit_status() {
        let args = ["-n", "add", "-host", "203.0.113.9", "192.0.2.1"];
        let ack = b"add host 203.0.113.9: gateway 192.0.2.1\n";
        assert!(acknowledged(&args, true, ack, b""));
        assert!(!acknowledged(&args, true, b"add host 203.0.113.9: gateway 192.0.2.1: File exists\n", b""));
        assert!(!acknowledged(&args, true, ack, b"route: writing to routing socket: File exists\n"));
        assert!(!acknowledged(&args, false, ack, b""));
        assert!(!acknowledged(&args, true, b"", b""));
        let net = ["-n","delete","-net","198.51.100.0/24"];
        for text in ["delete net 198.51.100.0/24\n", "delete net 198.51.100.0\n"] {
            assert!(acknowledged(&net, true, text.as_bytes(), b""));
        }
    }

    #[test]
    fn conflicting_and_borrowed_routes_are_never_changed_or_deleted() {
        let journal=temp("foreign-owner"); let routes=DirectRoutes::new(journal.clone(),"B1".into(),false);
        let calls=std::sync::Arc::new(Mutex::new(Vec::new()));let seen=calls.clone();
        routes.test_commands(Box::new(move |args|{seen.lock().unwrap().push(args.join(" "));1}),crate::network_check::Output{ok:true,text:"Destination Gateway Flags Netif Expire\n203.0.113.9 192.168.1.1 UGHS en0\n".into()});
        // An exclusive add conflict with the desired signature is usable,
        // but grants no mutation authority over the existing route.
        assert!(routes.add(&["203.0.113.9".into()],"192.168.1.1"));
        assert!(!fs::read_to_string(&journal).unwrap().contains("203.0.113.9"));
        assert!(routes.repoint("192.168.2.1"));assert!(routes.addresses().is_empty());
        assert!(!routes.add(&["203.0.113.9".into()],"192.168.2.1"));
        assert!(routes.remove_all());
        assert!(calls.lock().unwrap().iter().all(|call|call.contains(" add ")));

        // Even a previously owned entry can have been replaced externally.
        routes.test_commands(Box::new(|_|0),crate::network_check::Output::default());
        assert!(routes.add(&["203.0.113.9".into()],"192.168.1.1"));
        routes.test_commands(Box::new(|_|panic!("successor route must not be mutated")),crate::network_check::Output{ok:true,text:"Destination Gateway Flags Netif Expire\n203.0.113.9 192.168.9.1 UGHS en5\n".into()});
        assert!(routes.repoint("192.168.2.1"));assert!(routes.addresses().is_empty());
        assert!(routes.remove_all());fs::remove_dir_all(journal.parent().unwrap()).unwrap();
    }

    #[test]
    fn journal_read_and_rename_failures_do_not_mutate_routes_or_truncate_other_data() {
        let journal=temp("journal-io");fs::create_dir_all(&journal).unwrap();
        fs::write(journal.join("sentinel"),"keep").unwrap();
        let routes=DirectRoutes::new(journal.clone(),"B1".into(),false);
        routes.test_commands(Box::new(|_|panic!("unreadable journal must prevent mutation")),crate::network_check::Output::default());
        assert!(!routes.add(&["203.0.113.9".into()],"192.168.1.1"));
        assert!(atomic_journal(&journal,"replacement").is_err(),"rename onto a directory must fail");
        assert_eq!(fs::read_to_string(journal.join("sentinel")).unwrap(),"keep");
        assert_eq!(fs::read_dir(journal.parent().unwrap()).unwrap().count(),1,"temporary write must be cleaned up");
        fs::remove_dir_all(journal.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_different_interface_with_the_same_gateway_still_repoints_owned_routes() {
        let journal=temp("same-gateway");let routes=DirectRoutes::new(journal.clone(),"B1".into(),false);
        routes.test_commands(Box::new(|_|0),crate::network_check::Output::default());
        assert!(routes.add(&["203.0.113.9".into()],"192.168.1.1"));
        let changes=std::sync::Arc::new(Mutex::new(0));let count=changes.clone();
        routes.test_commands(Box::new(move |args|{assert!(args.contains(&"change"));*count.lock().unwrap()+=1;0}),crate::network_check::Output{ok:true,text:"Destination Gateway Flags Netif Expire\n203.0.113.9 192.168.1.1 UGHS en0\n".into()});
        assert!(routes.repoint("192.168.1.1"));assert_eq!(*changes.lock().unwrap(),1);
        fs::remove_dir_all(journal.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_move_is_not_confirmed_until_the_new_gateway_and_interface_are_visible() {
        let journal = temp("repoint-readback");
        let routes = DirectRoutes::new(journal.clone(), "B1".into(), false);
        let entries = ["203.0.113.9".to_owned()];
        routes.test_commands(Box::new(|_| 0), crate::network_check::Output::default());
        assert!(routes.add(&entries, "192.0.2.1"));

        let observed = std::sync::Arc::new(Mutex::new(Some("192.0.2.1")));
        let read = observed.clone();
        let after = observed.clone();
        routes.test_route_table(Box::new(move |_| { *after.lock().unwrap() = None; 0 }), Box::new(move || {
            match *read.lock().unwrap() {
                Some(gw) => crate::network_check::Output { ok: true,
                    text: format!("Destination Gateway Flags Netif Expire\n203.0.113.9 {gw} UGHS en0\n") },
                None => crate::network_check::Output::default(),
            }
        }));
        assert!(!routes.repoint_via("192.0.2.2", Some("en0")));
        assert!(routes.addresses().is_empty());
        assert!(fs::read_to_string(&journal).unwrap().contains("install 203.0.113.9 192.0.2.2"));
        routes.test_commands(Box::new(|_| 0), crate::network_check::Output {
            ok: true, text: "Destination Gateway Flags Netif Expire\n203.0.113.9 192.0.2.2 UGHS en0\n".into() });
        assert!(routes.repoint_via("192.0.2.2", Some("en0")));
        assert_eq!(routes.addresses(), entries);
        assert_eq!(fs::read_to_string(&journal).unwrap(), "boot B1\n203.0.113.9 192.0.2.2\n");
        fs::remove_dir_all(journal.parent().unwrap()).unwrap();
    }

    #[test]
    fn unknown_or_failed_cleanup_keeps_only_pending_entries_for_retry() {
        let journal=temp("cleanup-pending");
        fs::write(&journal,"boot B1\n203.0.113.9 192.168.1.1\n203.0.113.10 192.168.1.1\n").unwrap();
        let first=undo_with(&journal,false,&|ip|ip=="203.0.113.9");
        assert_eq!(first.retired,1);assert_eq!(cleanup_status(first),"pending 1");
        let text=fs::read_to_string(&journal).unwrap();assert!(!text.contains("203.0.113.9 "));assert!(text.contains("203.0.113.10 "));
        let unknown=undo_with(&journal,false,&|_|false);assert_eq!(cleanup_status(unknown),"pending 1");assert!(journal.exists());
        let done=undo_with(&journal,false,&|_|true);assert_eq!(cleanup_status(done),"removed 1");assert!(!journal.exists());
        fs::remove_dir_all(journal.parent().unwrap()).unwrap();
    }

    #[test]
    fn control_addresses_never_reach_add_change_delete_or_network_routes() {
        let own=HashSet::from([std::net::Ipv4Addr::new(203,0,113,8)]);
        for value in ["0.0.0.0","0.1.2.3","127.0.0.1","127.0.0.2","169.254.1.2","224.0.0.1","240.0.0.1","255.255.255.255","203.0.113.8"] {
            assert!(!gateway_entry(value,&own));
        }
        for value in ["10.0.0.1","172.16.0.1","192.168.1.5","203.0.113.9"] {assert!(gateway_entry(value,&own));}
        assert!(!gateway_entry("127.0.0.1/32",&own));
        assert!(networks_to_route(&["127.0.0.0/8".into(),"224.0.0.0/4".into(),"169.254.0.0/16".into()],&[]).is_empty());
        let journal=temp("control-protection");let routes=DirectRoutes::new(journal.clone(),"B1".into(),false);
        routes.test_commands(Box::new(|_|panic!("control route must not issue a system command")),crate::network_check::Output::default());
        assert!(routes.add(&["127.0.0.1".into(),"0.0.0.0".into(),"224.0.0.1".into()],"192.168.1.1"));
        assert!(routes.addresses().is_empty());
        assert!(delete_with("127.0.0.1",&|_|panic!("must not delete loopback")));
        fs::remove_dir_all(journal.parent().unwrap()).unwrap();
    }

    #[test]
    fn already_absent_routes_are_idempotent_but_unknown_or_present_are_not() {
        let header = "Destination Gateway Flags Netif Expire\n";
        for (suffix, expected) in [("default 192.168.1.1 UGSc en0\n",true),("203.0.113.9 192.168.1.1 UGHS en0\n",false)] {
            let journal=temp(if expected {"already-absent"}else{"still-present"});
            let routes=DirectRoutes::new(journal.clone(),"B1".into(),false);
            routes.test_commands(Box::new(|args| if args.contains(&"delete") {1}else{0}), crate::network_check::Output {ok:true,text:format!("{header}{suffix}")});
            assert!(routes.add(&["203.0.113.9".into()],"192.168.1.1"));
            assert_eq!(routes.remove(&["203.0.113.9".into()]), expected);
            assert_eq!(routes.addresses().is_empty(),expected);
            assert_eq!(!fs::read_to_string(&journal).unwrap().contains("203.0.113.9"),expected);
            fs::remove_dir_all(journal.parent().unwrap()).unwrap();
        }
        assert_eq!(table_contains("permission denied","203.0.113.9"),None);
        assert_eq!(table_contains(&format!("{header}203.0.113 192.168.1.1 UGS en0\n"),"203.0.113.9"),Some(false));
        assert_eq!(table_contains(&format!("{header}10.20/16 192.168.1.1 UGS en0\n"),"10.20.0.0/16"),Some(true));
    }

    #[test]
    fn failed_journal_does_not_claim_a_route() {
        let j = temp("bad-journal");
        fs::create_dir_all(&j).unwrap();
        let r = DirectRoutes::new(j.clone(), "B1".into(), true);
        assert!(!r.add(&["203.0.113.9".into()], "192.168.1.1"));
        assert!(r.addresses().is_empty());
        fs::remove_dir_all(j.parent().unwrap()).unwrap();
    }

    #[test]
    fn start_undo_this_boot_only() {
        let j = temp("start");
        fs::write(&j, "boot B1\n203.0.113.9 192.168.1.1\n10.0.0.0/8 192.168.1.1\n").unwrap();
        assert_eq!(undo_at_start(&j, Some("B1"), true), "removed 2");
        assert_eq!(undo_at_start(&j, Some("B1"), true), "none");
        fs::write(&j, "boot B0\n203.0.113.9 192.168.1.1\n").unwrap();
        assert_eq!(undo_at_start(&j, Some("B1"), true), "dropped");
        fs::write(&j, "boot B1\n203.0.113.9 192.168.1.1\n").unwrap();
        assert_eq!(undo_at_start(&j, None, true), "dropped", "unknown boot counts as another");
    }

    #[test]
    fn which_networks_are_routed() {
        let lan = cidr_range("192.168.50.0/24").unwrap();
        let nets: Vec<String> = ["192.168.0.0/16", "192.168.50.0/24", "192.168.50.128/25", "10.9.0.0/16", "1.2.3.4"]
            .iter().map(|s| s.to_string()).collect();
        assert_eq!(networks_to_route(&nets, &[lan]), vec!["192.168.0.0/16", "10.9.0.0/16"]);
        let two = [cidr_range("192.168.20.0/22").unwrap(), cidr_range("192.168.30.0/23").unwrap()];
        let nets: Vec<String> = ["192.168.20.0/22", "192.168.30.0/23", "172.16.0.0/12"].iter().map(|s| s.to_string()).collect();
        assert_eq!(networks_to_route(&nets, &two), vec!["172.16.0.0/12"]);
        assert!(is_network("10.0.0.0/8") && !is_network("10.0.0.0/0") && !is_network("10.0.0.0"));
    }

    #[test]
    fn routerless_local_vm_private_networks_are_collected_and_routed_or_public_excluded() {
        let ip = |s: &str| s.parse::<Ipv4Addr>().unwrap();
        let entries = vec![
            ("bridge100".into(), ip("10.211.55.2"), ip("255.255.255.0")),
            ("vmenet0".into(), ip("192.168.64.1"), ip("255.255.255.0")),
            ("vmnet8".into(), ip("172.16.88.1"), ip("255.255.255.0")),
            ("bridge101".into(), ip("198.19.249.1"), ip("255.255.255.0")),
            // A Thunderbolt bridge with a router is a physical LAN, not a VM network.
            ("bridge0".into(), ip("192.168.1.5"), ip("255.255.255.0")),
            // Physical en0, link-local, and public addresses are excluded.
            ("en0".into(), ip("192.168.2.5"), ip("255.255.255.0")),
            ("bridge102".into(), ip("169.254.10.1"), ip("255.255.0.0")),
            ("bridge103".into(), ip("203.0.113.1"), ip("255.255.255.0")),
        ];
        let routed: HashSet<String> = ["bridge0".to_string(), "en0".to_string()].into_iter().collect();
        assert_eq!(
            local_vm_networks_from(&entries, &routed),
            vec!["10.211.55.0/24", "192.168.64.0/24", "172.16.88.0/24", "198.19.249.0/24"]
        );
        // Zero mask is skipped, /8 private mask is capped to /16, duplicate CIDRs collapse.
        let edge = vec![
            ("bridge104".into(), ip("10.20.30.1"), ip("0.0.0.0")),
            ("bridge105".into(), ip("10.20.30.1"), ip("255.0.0.0")),
            ("bridge106".into(), ip("10.20.40.1"), ip("255.255.0.0")),
            ("bridge107".into(), ip("127.0.0.1"), ip("255.0.0.0")),
        ];
        assert_eq!(local_vm_networks_from(&edge, &HashSet::new()), vec!["10.20.0.0/16"]);
    }

    #[test]
    fn route_acknowledgement_enforces_exact_darwin_format() {
        assert!(acknowledged(
            &["-n", "change", "default", "192.168.1.1"],
            true,
            b"change net default: gateway 192.168.1.1\n",
            b"",
        ));
        assert!(acknowledged(
            &["-n", "add", "-net", "10.0.0.0/8", "-interface", "utun5", "-proto1"],
            true,
            b"add net 10.0.0.0: gateway utun5\n",
            b"",
        ));
        assert!(acknowledged(
            &["-n", "delete", "-host", "198.51.100.7"],
            true,
            b"delete host 198.51.100.7\n",
            b"",
        ));
        // Non-empty stderr, non-zero exit, unknown flag, or mismatched output must be rejected.
        assert!(!acknowledged(
            &["-n", "add", "-host", "198.51.100.7", "192.168.1.1"],
            true,
            b"add host 198.51.100.7: gateway 192.168.1.1\n",
            b"route: writing to routing socket: File exists\n",
        ));
        assert!(!acknowledged(
            &["-n", "add", "-net", "10.0.0.0/8", "-interface", "utun5", "-badflag"],
            true,
            b"add net 10.0.0.0/8: gateway utun5\n",
            b"",
        ));
        assert!(!acknowledged(
            &["-n", "flush"],
            true,
            b"flush\n",
            b"",
        ));
    }
}

#[cfg(test)]
mod r2_tests;
