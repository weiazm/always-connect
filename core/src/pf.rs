//! pf kill-switch anchor generator (DESIGN.md §6.4, second line of
//! defense). Pure text generation: no pfctl invocation, no file I/O.
//! The privileged Helper owns loading (`pfctl -a ANCHOR -f file`) and
//! removal (`pfctl -a ANCHOR -F rules`); this module only decides WHAT
//! the rules say, so it is fully testable on Linux.
//!
//! Semantics (pf `quick` = first match wins, so order is the policy):
//! 1. Everything on the tunnel interface passes (it is already inside
//!    the VPN; the kill switch guards the PHYSICAL interface).
//! 2. Loopback passes.
//! 3. DHCP client traffic (UDP 68 -> 67) passes: without it the machine
//!    cannot obtain a LAN address at all.
//! 4. The gateway IPs pass (all protocols): the reconnect itself must
//!    reach the gateway through pf, or the client could never recover
//!    while the rules are installed. This is why gateway endpoints are
//!    REQUIRED (empty list is an error, not a silent footgun).
//! 5. The allowlist networks pass (union of split-excludes and the
//!    kill-switch allowlist, deduplicated, order preserved).
//!    Rules 4, 5 and the DNS pass are `no state`: pf's implicit
//!    `flags S/SA keep state` only lets a TCP connection's first SYN
//!    match, so a connection opened BEFORE the anchor loaded (the
//!    certificate relay's link to the gateway is opened before the
//!    tunnel comes up) had every later packet fall through to the final
//!    block and died by timeout (DESIGN.md §23.6, measured).
//! 6. Bonjour discovery passes (mDNS 224.0.0.251 / ff02::fb port 5353)
//!    and IPv6 link-local (fe80::/10) passes.
//! 7. The final rule depends on the mode (DESIGN.md §17.5):
//!    - blocking set (allow_direct_egress = false, the default): everything
//!      else outbound on the physical interface is dropped. This is the
//!      fail-closed set, loaded when the tunnel is down.
//!    - connected set (allow_direct_egress = true): everything else
//!      outbound on the physical interface passes, so provider-pumped
//!      direct-rule traffic can egress. Loaded only on the connect
//!      hook, while the tunnel is up; a drop reloads the blocking set.
//!
//! Caller responsibilities, stated plainly because the generator cannot
//! enforce them: resolve gateway hostnames to IPs BEFORE calling (this
//! API takes IPs only); regenerate + reload when a gateway IP changes;
//! these rules require an established or previously known tunnel. They
//! cannot attest to a cold login that failed during TLS authentication.
//! Treat a pfctl load failure as a hard error surfaced to the
//! user, never as a silent skip. Rules are outbound-only; inbound
//! traffic is untouched by this anchor. pfctl itself is the final
//! validator of the generated text.

use std::fmt;

/// pf anchor name the Helper loads this text under. It must sit under
/// an anchor the main ruleset evaluates: macOS's /etc/pf.conf only
/// references `com.apple/*` (and vendor anchors), so a top-level name
/// would load fine and never be evaluated (DESIGN.md §20.5).
pub const ANCHOR: &str = "com.apple/300.AlwaysConnect";

/// Inputs to anchor generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PfInput {
    /// Physical interface, e.g. "en0".
    pub physical_if: String,
    /// Tunnel interface, e.g. "utun5".
    pub tunnel_if: String,
    /// Gateway IPs (resolved, not hostnames). Must be non-empty.
    pub gateway_ips: Vec<String>,
    /// Networks allowed out the physical interface, as CIDRs
    /// (e.g. "192.168.0.0/16"). Union of split-excludes and the
    /// kill-switch allowlist; deduplicated in output.
    pub allow_networks: Vec<String>,
    /// Connected set (DESIGN.md §17.5): when true, the final rule
    /// passes the rest of physical-interface outbound instead of
    /// dropping it, so provider-pumped direct traffic can egress.
    /// False (the default) keeps the fail-closed blocking set.
    pub allow_direct_egress: bool,
    /// Let DNS (UDP/TCP port 53) out the physical interface
    /// (DESIGN.md §二十一). The Cisco engine needs it in the blocking
    /// set: re-establishing a lost session resolves the gateway's
    /// hostname, and a resolver off the allowlisted LAN (an office
    /// network's) would otherwise be unreachable, so the client could
    /// never reconnect. Leaks lookups only, never traffic.
    pub allow_dns: bool,
    /// The local network's DNS servers (plan v2, DESIGN.md §25.8): port
    /// 53 passes to these only — the DNS forwarder asks them for the
    /// listed domains. Narrower than `allow_dns`.
    pub dns_servers: Vec<String>,
    /// Gateway-supplied DNS for system resolution when no forwarder is running.
    pub tunnel_dns_servers: Vec<String>,
    /// Plan v2 (§25.8): declare the `<ac_direct>` table in the anchor and
    /// pass outbound to it; the background service fills it with the
    /// addresses of the domains that skip the VPN.
    pub direct_table: bool,
    /// Restrict physical DNS to the root forwarder/bootstrap resolver.
    pub strict_dns: bool,
    /// Declare the table but keep its optional bypass inactive.
    pub block_direct: bool,
}

/// The direct-address table's name (Sources/Helper/NetworkGuard.swift).
pub const DIRECT_TABLE: &str = "ac_direct";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PfError {
    EmptyInterface,
    EmptyGateway,
    BadNetwork(String),
    BadIp(String),
}

impl fmt::Display for PfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PfError::EmptyInterface => write!(f, "interface name must be non-empty"),
            PfError::EmptyGateway => write!(
                f,
                "at least one gateway IP is required: without it pf would block the reconnect itself"
            ),
            PfError::BadNetwork(n) => write!(f, "invalid CIDR network: {n}"),
            PfError::BadIp(ip) => write!(f, "invalid IP address: {ip}"),
        }
    }
}

impl std::error::Error for PfError {}

fn valid_iface(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| !c.is_whitespace())
}

fn valid_ipv4(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.len() <= 3
                && p.chars().all(|c| c.is_ascii_digit())
                && p.parse::<u16>().map(|n| n <= 255).unwrap_or(false)
        })
}

fn valid_ipv6_shape(s: &str) -> bool {
    // Shape check only (pfctl validates fully on load): must contain a
    // colon, no whitespace, no slash, hex digits/colons/dots only.
    !s.is_empty()
        && s.contains(':')
        && !s.contains('/')
        && s.chars()
            .all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.')
}

fn valid_ip(s: &str) -> bool {
    valid_ipv4(s) || valid_ipv6_shape(s)
}

fn valid_cidr(s: &str) -> bool {
    let mut it = s.split('/');
    let (Some(addr), Some(prefix), None) = (it.next(), it.next(), it.next()) else {
        return false;
    };
    if prefix.is_empty() || !prefix.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    let prefix: u32 = match prefix.parse() {
        Ok(n) => n,
        Err(_) => return false,
    };
    if addr.contains(':') {
        valid_ipv6_shape(addr) && prefix <= 128
    } else {
        valid_ipv4(addr) && prefix <= 32
    }
}

/// The proxied sites' anchor (DESIGN.md §69), apart from the kill switch's
/// so it exists exactly while proxy rules run, with or without drop
/// protection. A sibling under com.apple/, which the main ruleset evaluates
/// for translation (rdr-anchor) and filtering alike.
pub const PROXY_ANCHOR: &str = "com.apple/301.AlwaysConnectProxy";

/// TCP to the proxied range and the networks the proxy rules wrote comes
/// back to the listener on `tcp`, UDP to the one on `udp` (only when a
/// SOCKS5 proxy can carry it); every other packet to them is refused at
/// once (an ICMP error, so apps fall back without waiting). Without a
/// listener everything to them is refused: never passed on another way.
pub fn proxy_redirect(tcp: Option<u16>, udp: Option<u16>, networks: &[String]) -> String {
    let range = crate::split_proxy::FAKE_NETWORK;
    let mut targets = vec![range.to_owned()];
    for n in networks {
        if valid_cidr(n) && !n.contains(':') && !targets.contains(n) { targets.push(n.clone()); }
    }
    let to = if targets.len() == 1 { targets[0].clone() } else { format!("{{ {} }}", targets.join(", ")) };
    let mut out = String::from("# AlwaysConnect proxied sites (generated; do not hand-edit)\n");
    let tcp = tcp.filter(|p| *p > 0);
    let udp = udp.filter(|p| *p > 0);
    if let Some(port) = tcp {
        out.push_str(&format!("rdr on lo0 inet proto tcp from any to {to} -> 127.0.0.1 port {port}\n"));
    }
    if let Some(port) = udp {
        out.push_str(&format!("rdr on lo0 inet proto udp from any to {to} -> 127.0.0.1 port {port}\n"));
    }
    // The redirected packets are passed here, not by `rdr pass`: its states
    // float (interface "all"), which the pre-login check refuses to judge,
    // so a later login stopped and drop protection held the network
    // (measured on the real Mac 2026-11-25). These states stay on lo0.
    if let Some(port) = tcp {
        out.push_str(&format!("pass in quick on lo0 inet proto tcp from any to 127.0.0.1 port {port} keep state (if-bound)\n"));
    }
    if let Some(port) = udp {
        out.push_str(&format!("pass in quick on lo0 inet proto udp from any to 127.0.0.1 port {port} keep state (if-bound)\n"));
    }
    out.push_str(&format!("block return in quick on lo0 inet from any to {to}\n"));
    out
}

/// Before authentication there is no trusted tunnel. Keep DNS on loopback and
/// admit only the selected gateway transport and directly attached private LANs.
pub fn login_rules(physical: &str, gateways: &[String], port: u16, udp: bool, lans: &[String]) -> Option<String> {
    login_rules_with_datagram(physical, gateways, port, udp, lans, None)
}

pub(crate) fn login_rules_with_datagram(physical: &str, gateways: &[String], port: u16, udp: bool,
                                       lans: &[String], flow: Option<&crate::relay::DatagramFlow>) -> Option<String> {
    if port == 0 || (!valid_iface(physical) && !(physical.is_empty() && gateways.is_empty() && lans.is_empty())) { return None; }
    let mut out = String::from("pass out quick on lo0 all no state\nblock drop out quick proto { udp tcp } to any port 53\n");
    let transport = if udp { "{ tcp udp }" } else { "tcp" };
    for raw in gateways {
        let ip = raw.parse::<std::net::IpAddr>().ok()?;
        out.push_str(&format!("pass out quick on {physical} proto {transport} to {ip} port {port} no state\n"));
    }
    if let Some(f) = flow {
        if udp || f.interface != physical || f.peer.port() != port || f.source.port() < 1024 || f.listener == 0 ||
            !crate::direct_routes::ordinary_unicast(*f.source.ip()) ||
            !gateways.iter().any(|g| g.parse().ok() == Some(*f.peer.ip())) { return None; }
        out.push_str(&format!("pass out quick on {physical} inet proto udp from {} port {} to {} port {port} no state\n",
                              f.source.ip(), f.source.port(), f.peer.ip()));
    }
    for lan in lans {
        if !valid_cidr(lan) { return None; }
        out.push_str(&format!("pass out quick on {physical} to {lan} no state\n"));
    }
    out.push_str("pass out quick inet proto udp from any port 68 to any port 67 no state\n");
    out.push_str("pass out quick inet6 proto udp from fe80::/10 port 546 to ff02::1:2 port 547 no state\n");
    out.push_str("pass out quick inet6 proto icmp6 to ff02::/16 no state\n");
    out.push_str("pass out quick inet6 to fe80::/10 no state\n");
    out.push_str("pass out quick proto udp to 224.0.0.251 port 5353 no state\n");
    out.push_str("pass out quick proto udp to ff02::fb port 5353 no state\n");
    out.push_str("block drop out quick all\n");
    Some(out)
}

/// Generate the anchor text. Deterministic: same input, same output
/// byte for byte (tests pin the exact text).
pub fn generate(input: &PfInput) -> Result<String, PfError> {
    if !valid_iface(&input.physical_if) || !valid_iface(&input.tunnel_if) {
        return Err(PfError::EmptyInterface);
    }
    if input.gateway_ips.is_empty() {
        return Err(PfError::EmptyGateway);
    }
    for ip in &input.gateway_ips {
        if !valid_ip(ip) {
            return Err(PfError::BadIp(ip.clone()));
        }
    }
    let mut dns_servers: Vec<&str> = Vec::new();
    for ip in &input.dns_servers {
        if !valid_ip(ip) {
            return Err(PfError::BadIp(ip.clone()));
        }
        if !dns_servers.contains(&ip.as_str()) {
            dns_servers.push(ip.as_str());
        }
    }
    let mut tunnel_dns_servers: Vec<&str> = Vec::new();
    for ip in &input.tunnel_dns_servers {
        if !valid_ip(ip) { return Err(PfError::BadIp(ip.clone())); }
        if !tunnel_dns_servers.contains(&ip.as_str()) { tunnel_dns_servers.push(ip.as_str()); }
    }
    let mut networks: Vec<&str> = Vec::new();
    for n in &input.allow_networks {
        if !valid_cidr(n) {
            return Err(PfError::BadNetwork(n.clone()));
        }
        if !networks.contains(&n.as_str()) {
            networks.push(n.as_str());
        }
    }

    let phys = &input.physical_if;
    let mut out = String::new();
    out.push_str("# AlwaysConnect kill-switch anchor (generated; do not hand-edit)\n");
    out.push_str(&format!(
        "# Physical interface: {phys}. Tunnel interface: {}.\n",
        input.tunnel_if
    ));
    if input.direct_table {
        // Declared empty; pf keeps it (persist) while the service adds
        // and deletes addresses without reloading the rules.
        out.push_str(&format!("table <{DIRECT_TABLE}> persist\n"));
    }
    if input.strict_dns || input.direct_table {
        // DNS authorization precedes every broad interface permission.
        // Normal applications use the local forwarder; only its root sockets
        // may ask upstream servers. Interface membership alone is insufficient.
        out.push_str("pass out quick on lo0 inet proto { udp tcp } to 127.0.0.0/8 port 53 no state\n");
        out.push_str("pass out quick on lo0 inet6 proto { udp tcp } to ::1 port 53 no state\n");
        let sender = if input.direct_table { " user root" } else { "" };
        for ip in &tunnel_dns_servers {
            out.push_str(&format!("pass out quick on {} proto {{ udp tcp }} to {ip} port 53{sender} no state\n", input.tunnel_if));
        }
        for ip in &dns_servers {
            out.push_str(&format!("pass out quick on {phys} proto {{ udp tcp }} to {ip} port 53 user root no state\n"));
        }
        out.push_str("block drop out quick proto { udp tcp } to any port 53\n");
    }
    // Tunnel and loopback passes are `no state` like the gateway pass
    // (§26.8): with pf's implicit `flags S/SA keep state` only a SYN
    // matches, so every connection opened before the anchor loaded —
    // openconnect's link to the certificate relay on 127.0.0.1 above
    // all — had its next packet fall through to the final block. The
    // split set ends in a block, so connecting cut the tunnel's own
    // carrier and the Mac went offline (measured 2026-11-05).
    out.push_str(&format!("pass out quick on {} all no state\n", input.tunnel_if));
    // Legacy compatibility for reconnecting and parallel tunnel interfaces.
    // Diagnostics report this broader permission; it does not prove exclusive
    // company-VPN egress. Strict DNS has already met its separate barrier.
    let tuns: Vec<String> = (0..64).map(|n| format!("utun{n}")).collect();
    out.push_str(&format!("pass out quick on {{ {} }} all no state\n", tuns.join(" ")));
    out.push_str("pass out quick on lo0 all no state\n");
    out.push_str("pass out quick inet proto udp from any port 68 to any port 67 no state\n");
    // Passes and the final block apply to EVERY interface (DESIGN.md
    // §25.3): a drop that moves the default route to another interface
    // (Ethernet, a dock, a phone hotspot) must not leak around a block
    // that only watched the interface in use at connect time.
    for ip in &input.gateway_ips {
        out.push_str(&format!("pass out quick to {ip} no state\n"));
    }
    for n in &networks {
        out.push_str(&format!("pass out quick to {n} no state\n"));
    }
    out.push_str("pass out quick proto udp to 224.0.0.251 port 5353 no state\n");
    out.push_str("pass out quick proto udp to ff02::fb port 5353 no state\n");
    // Link-scoped multicast cannot carry traffic to the public Internet.
    // Keep neighbour/router discovery and DHCPv6 working on the LAN.
    out.push_str("pass out quick inet6 proto icmp6 to ff02::/16 no state\n");
    out.push_str("pass out quick inet6 proto udp from fe80::/10 port 546 to ff02::1:2 port 547 no state\n");
    out.push_str("pass out quick inet6 to fe80::/10 no state\n");
    if !input.strict_dns && !input.direct_table {
        for ip in &dns_servers {
            out.push_str(&format!("pass out quick proto {{ udp tcp }} to {ip} port 53 no state\n"));
        }
    }
    if input.direct_table && !input.block_direct {
        out.push_str(&format!("pass out quick to <{DIRECT_TABLE}> no state\n"));
    }
    if input.allow_dns {
        out.push_str("pass out quick proto { udp tcp } to any port 53 no state\n");
    }
    if input.allow_direct_egress {
        out.push_str(&format!("pass out quick on {phys} all no state\n"));
    } else {
        out.push_str("block drop out quick all\n");
    }
    Ok(out)
}

/// Options for `pfctl -O -f -` that make pf filter lo0 again (§94.8,
/// §94.14). Loading options drops every interface skip flag and resets
/// limits not named, so the system file's own `set` lines go back in and
/// every skip but lo0 (a VM bridge's) is kept. None when the file has a
/// continued line this does not parse.
pub fn loopback_options(pf_conf: &str, skipped: &std::collections::BTreeSet<String>) -> Option<String> {
    let mut out = String::new();
    for line in pf_conf.lines().map(str::trim) {
        if line.ends_with('\\') { return None; }
        let mut words = line.split_whitespace();
        if words.next() != Some("set") || words.next() == Some("skip") { continue; }
        out.push_str(line);
        out.push('\n');
    }
    let keep: Vec<_> = skipped.iter().map(String::as_str)
        .filter(|name| *name != "lo0" && !name.is_empty()
            && name.bytes().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c)))
        .collect();
    if !keep.is_empty() { out.push_str(&format!("set skip on {{ {} }}\n", keep.join(" "))); }
    Some(out)
}

/// Whether `pfctl -s Interfaces -v` lists lo0 as skipped (§94.8).
pub fn loopback_skipped(interfaces: &str) -> bool {
    interfaces.lines().any(|line| {
        let mut words = line.split_whitespace();
        words.next() == Some("lo0") && words.any(|word| word == "(skip)")
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn loopback_options_keep_the_system_options_and_every_other_skip() {
        use std::collections::BTreeSet;
        let conf = "# comment\nset limit {tables 10000, table-entries 400000}\nset skip on lo0\nscrub-anchor \"com.apple/*\"\nanchor \"com.apple/*\"\n";
        let skipped: BTreeSet<String> = ["lo0", "bridge100", "bad;name"].map(String::from).into();
        assert_eq!(super::loopback_options(conf, &skipped).unwrap(),
            "set limit {tables 10000, table-entries 400000}\nset skip on { bridge100 }\n");
        assert_eq!(super::loopback_options(conf, &["lo0".to_owned()].into()).unwrap(),
            "set limit {tables 10000, table-entries 400000}\n");
        assert_eq!(super::loopback_options("set limit { tables 1, \\\n table-entries 2 }\n", &BTreeSet::new()), None);
    }

    #[test]
    fn loopback_skip_is_read_from_the_interface_list() {
        let skipped = "all\nen0\nlo0 (skip)\nutun4\n";
        assert!(super::loopback_skipped(skipped));
        assert!(!super::loopback_skipped("all\nen0\nlo0\nbridge100 (skip)\n"));
        assert!(!super::loopback_skipped("lo01 (skip)\n"));
        assert!(!super::loopback_skipped(""));
    }

    use super::*;

    #[test]
    fn proxied_range_redirects_tcp_and_refuses_the_rest() {
        let lines = |text: String| text.lines().filter(|l| !l.starts_with('#')).map(str::to_owned).collect::<Vec<_>>();
        assert_eq!(lines(proxy_redirect(Some(50123), None, &[])), vec![
            "rdr on lo0 inet proto tcp from any to 198.19.128.0/17 -> 127.0.0.1 port 50123",
            "pass in quick on lo0 inet proto tcp from any to 127.0.0.1 port 50123 keep state (if-bound)",
            "block return in quick on lo0 inet from any to 198.19.128.0/17",
        ]);
        let nets = vec!["203.0.113.0/24".to_owned(), "bad".to_owned(), "2001:db8::/32".to_owned(), "203.0.113.0/24".to_owned()];
        assert_eq!(lines(proxy_redirect(Some(1), Some(2), &nets)), vec![
            "rdr on lo0 inet proto tcp from any to { 198.19.128.0/17, 203.0.113.0/24 } -> 127.0.0.1 port 1",
            "rdr on lo0 inet proto udp from any to { 198.19.128.0/17, 203.0.113.0/24 } -> 127.0.0.1 port 2",
            "pass in quick on lo0 inet proto tcp from any to 127.0.0.1 port 1 keep state (if-bound)",
            "pass in quick on lo0 inet proto udp from any to 127.0.0.1 port 2 keep state (if-bound)",
            "block return in quick on lo0 inet from any to { 198.19.128.0/17, 203.0.113.0/24 }",
        ]);
        // No floating states: the pre-login check reads every state.
        assert!(!proxy_redirect(Some(1), Some(2), &nets).contains("rdr pass"));
        assert!(!proxy_redirect(None, None, &nets).contains("rdr"));
        assert!(proxy_redirect(None, None, &nets).contains("203.0.113.0/24"), "no listener: still refused");
        assert!(!proxy_redirect(Some(0), None, &[]).contains("rdr"));
        assert_ne!(PROXY_ANCHOR, ANCHOR);
        assert!(PROXY_ANCHOR.starts_with("com.apple/"));
    }

    #[test]
    fn unauthenticated_login_has_only_the_carrier_and_lan_exceptions() {
        let lans = vec!["192.168.2.0/24".into()];
        let no_gateway = login_rules("en0", &[], 443, false, &lans).unwrap();
        assert!(!no_gateway.contains(" port 443") && !no_gateway.contains("utun"));
        assert!(no_gateway.find("to any port 53").unwrap() < no_gateway.find(&lans[0]).unwrap());
        for udp in [true, false] {
            let text = login_rules("en0", &["192.0.2.9".into()], 8443, udp, &lans).unwrap();
            assert!(text.contains("to 192.0.2.9 port 8443 no state"));
            assert_eq!(text.contains("proto { tcp udp } to 192.0.2.9"), udp);
            assert!(text.ends_with("block drop out quick all\n"));
            assert!(!text.contains("user root") && !text.contains("utun") && !text.contains("on en0 all"));
        }
    }

    #[test]
    fn our_passes_cannot_create_states_that_outlive_a_policy_change() {
        let mut input = secure_input();
        for connected in [false, true] {
            input.allow_direct_egress = connected;
            for line in generate(&input).unwrap().lines().filter(|r| r.starts_with("pass ")) {
                assert!(line.ends_with(" no state"), "stateful permission: {line}");
            }
        }
    }

    #[test]
    fn ipv6_cannot_use_the_dhcp_exception_and_lan_discovery_is_retained() {
        let text = generate(&secure_input()).unwrap();
        assert!(text.contains("pass out quick inet proto udp from any port 68 to any port 67"));
        assert!(!text.contains("pass out quick proto udp from any port 68"));
        assert!(text.contains("pass out quick inet6 to fe80::/10"));
        assert!(text.contains("to ff02::fb port 5353"));
        assert!(text.contains("inet6 proto icmp6 to ff02::/16 no state"));
        assert!(text.contains("from fe80::/10 port 546 to ff02::1:2 port 547"));
        assert!(text.ends_with("block drop out quick all\n"));
    }

    #[test]
    fn strict_dns_cannot_skip_the_barrier_through_a_tunnel_or_loopback_pass() {
        for table in [false, true] {
            let mut input = secure_input(); input.strict_dns = true; input.direct_table = table;
            input.dns_servers = vec!["192.168.1.1".into()];
            input.tunnel_dns_servers = vec!["10.1.1.1".into()];
            let text = generate(&input).unwrap();
            let root = text.find("to 192.168.1.1 port 53 user root no state").unwrap();
            let deny = text.find("block drop out quick proto { udp tcp } to any port 53").unwrap();
            let lan = text.find("pass out quick to 192.168.0.0/16").unwrap();
            assert!(root < deny && deny < lan);
            assert!(!text.contains("to 192.168.1.1 port 53 no state"));
            assert!(deny < text.find("on utun5 all").unwrap(),
                "a non-root DNS request must meet the DNS barrier before a tunnel permission");
            assert!(deny < text.find("on lo0 all").unwrap(),
                "loopback DNS requires a destination-specific exception, not a general bypass");
            for allowed in [
                "on lo0 inet proto { udp tcp } to 127.0.0.0/8 port 53 no state",
                "on lo0 inet6 proto { udp tcp } to ::1 port 53 no state",
                "on en0 proto { udp tcp } to 192.168.1.1 port 53 user root no state",
            ] {
                assert!(text.find(allowed).is_some_and(|at|at<deny),
                    "local clients and the root forwarder must retain their explicit DNS paths: {allowed}");
            }
            let upstream=if table {"on utun5 proto { udp tcp } to 10.1.1.1 port 53 user root no state"}
                else {"on utun5 proto { udp tcp } to 10.1.1.1 port 53 no state"};
            assert!(text.find(upstream).is_some_and(|at|at<deny));
        }
    }

    #[test]
    fn unavailable_forwarder_retains_system_dns_only_to_known_tunnel_servers() {
        let input:crate::network_guard::Inputs=serde_json::from_value(serde_json::json!({
            "tunnelIf":"utun5","physicalIf":"en0","gatewayIps":["203.0.113.1"],
            "allowNetworks":["192.168.0.0/16"],"allowDNS":false,
            "localDNSServers":["192.168.1.1"],"tunnelDNSServers":["10.1.1.1"],
            "strictDNS":true,"directTable":false,"blockDirect":false
        })).unwrap();
        let text=crate::network_guard::text(false,&input).unwrap();
        let denied=text.find("block drop out quick proto { udp tcp } to any port 53").unwrap();
        let system=text.find("pass out quick on utun5 proto { udp tcp } to 10.1.1.1 port 53 no state")
            .expect("system resolver needs a non-root path to the confirmed company DNS when no forwarder exists");
        assert!(system<denied);
        assert!(!text.contains("pass out quick on en0 proto { udp tcp } to 10.1.1.1"));
        assert!(!text.contains("pass out quick on utun5 proto { udp tcp } to any port 53 no state"));
        let mut forwarded=input;forwarded.direct_table=true;
        let text=crate::network_guard::text(false,&forwarded).unwrap();
        assert!(!text.contains("to 10.1.1.1 port 53 no state"),"a running forwarder keeps upstream DNS exclusive to root");
        assert!(text.contains("to 10.1.1.1 port 53 user root no state"));
        assert!(!text.contains("to any port 53 user root"),"upstream permission must stay within the gateway-supplied DNS set");
    }

    #[test]
    fn vpn_allows_udp_including_stun_and_dynamic_webrtc_ports() {
        let mut input = secure_input();
        input.direct_table = true;
        let rules = generate(&input).unwrap();
        assert!(rules.contains("pass out quick on utun5 all no state"));
        assert!(rules.contains("pass out quick to <ac_direct> no state"));
        assert!(rules.ends_with("block drop out quick all\n"));
        for port in [3478, 5349, 19302, 49152, 65535] {
            assert!(!rules.contains(&format!("block drop out quick proto udp to any port {port}")), "UDP is carried by the VPN, not disabled by port");
        }
        assert!(!rules.contains("pass out quick on en0 all"), "unlisted physical UDP must remain blocked on a drop");
    }

    #[test]
    fn dns_pass_only_when_asked_and_before_final_block() {
        let mut input = secure_input();
        assert!(!generate(&input).unwrap().contains("to any port 53\n"));
        input.allow_dns = true;
        let text = generate(&input).unwrap();
        let dns = text.find("proto { udp tcp } to any port 53").expect("dns line");
        let block = text.find("block drop out quick all").expect("block line");
        assert!(dns < block);
    }

    fn secure_input() -> PfInput {
        PfInput {
            physical_if: "en0".to_string(),
            tunnel_if: "utun5".to_string(),
            gateway_ips: vec!["203.0.113.10".to_string()],
            allow_networks: vec!["192.168.0.0/16".to_string()],
            allow_direct_egress: false,
            allow_dns: false,
            dns_servers: vec![],
            tunnel_dns_servers: vec![],
            direct_table: false,
            strict_dns: false,
            block_direct: false,
        }
    }

    #[test]
    fn secure_mode_exact_output() {
        let expected = "# AlwaysConnect kill-switch anchor (generated; do not hand-edit)\n\
# Physical interface: en0. Tunnel interface: utun5.\n\
pass out quick on utun5 all no state\n\
pass out quick on { utun0 utun1 utun2 utun3 utun4 utun5 utun6 utun7 utun8 utun9 utun10 utun11 utun12 utun13 utun14 utun15 utun16 utun17 utun18 utun19 utun20 utun21 utun22 utun23 utun24 utun25 utun26 utun27 utun28 utun29 utun30 utun31 utun32 utun33 utun34 utun35 utun36 utun37 utun38 utun39 utun40 utun41 utun42 utun43 utun44 utun45 utun46 utun47 utun48 utun49 utun50 utun51 utun52 utun53 utun54 utun55 utun56 utun57 utun58 utun59 utun60 utun61 utun62 utun63 } all no state\n\
pass out quick on lo0 all no state\n\
pass out quick inet proto udp from any port 68 to any port 67 no state\n\
pass out quick to 203.0.113.10 no state\n\
pass out quick to 192.168.0.0/16 no state\n\
pass out quick proto udp to 224.0.0.251 port 5353 no state\n\
pass out quick proto udp to ff02::fb port 5353 no state\n\
pass out quick inet6 proto icmp6 to ff02::/16 no state\n\
pass out quick inet6 proto udp from fe80::/10 port 546 to ff02::1:2 port 547 no state\n\
pass out quick inet6 to fe80::/10 no state\n\
block drop out quick all\n";
        assert_eq!(generate(&secure_input()).unwrap(), expected);
    }

    #[test]
    fn connected_mode_passes_physical_outbound() {
        let input = PfInput {
            allow_direct_egress: true,
            allow_dns: false,
            ..secure_input()
        };
        let expected = "# AlwaysConnect kill-switch anchor (generated; do not hand-edit)\n\
# Physical interface: en0. Tunnel interface: utun5.\n\
pass out quick on utun5 all no state\n\
pass out quick on { utun0 utun1 utun2 utun3 utun4 utun5 utun6 utun7 utun8 utun9 utun10 utun11 utun12 utun13 utun14 utun15 utun16 utun17 utun18 utun19 utun20 utun21 utun22 utun23 utun24 utun25 utun26 utun27 utun28 utun29 utun30 utun31 utun32 utun33 utun34 utun35 utun36 utun37 utun38 utun39 utun40 utun41 utun42 utun43 utun44 utun45 utun46 utun47 utun48 utun49 utun50 utun51 utun52 utun53 utun54 utun55 utun56 utun57 utun58 utun59 utun60 utun61 utun62 utun63 } all no state\n\
pass out quick on lo0 all no state\n\
pass out quick inet proto udp from any port 68 to any port 67 no state\n\
pass out quick to 203.0.113.10 no state\n\
pass out quick to 192.168.0.0/16 no state\n\
pass out quick proto udp to 224.0.0.251 port 5353 no state\n\
pass out quick proto udp to ff02::fb port 5353 no state\n\
pass out quick inet6 proto icmp6 to ff02::/16 no state\n\
pass out quick inet6 proto udp from fe80::/10 port 546 to ff02::1:2 port 547 no state\n\
pass out quick inet6 to fe80::/10 no state\n\
pass out quick on en0 all no state\n";
        assert_eq!(generate(&input).unwrap(), expected);
        // The blocking set is unchanged by the new field's default.
        assert!(generate(&secure_input())
            .unwrap()
            .ends_with("block drop out quick all\n"));
    }

    #[test]
    fn split_mode_extra_networks_and_ipv6() {
        let input = PfInput {
            allow_networks: vec![
                "192.168.0.0/16".to_string(),
                "10.0.0.0/8".to_string(),
                "2001:db8:1::/48".to_string(),
            ],
            gateway_ips: vec!["2001:db8::1".to_string()],
            ..secure_input()
        };
        let text = generate(&input).unwrap();
        // Order preserved: gateway, then allowlist in given order.
        let gw = text.find("to 2001:db8::1 no state\n").unwrap();
        let lan = text.find("to 192.168.0.0/16 no state\n").unwrap();
        let extra = text.find("to 10.0.0.0/8 no state\n").unwrap();
        let v6 = text.find("to 2001:db8:1::/48 no state\n").unwrap();
        let block = text.find("block drop out quick all\n").unwrap();
        assert!(gw < lan && lan < extra && extra < v6 && v6 < block);
    }

    #[test]
    fn blocking_set_covers_every_interface() {
        let text = generate(&secure_input()).unwrap();
        // No pass or block line is tied to the physical interface: a
        // drop that moves traffic to another interface stays blocked.
        assert!(!text.lines().any(|l| l.contains(" on en0")));
        assert!(text.ends_with("block drop out quick all\n"));
    }

    #[test]
    fn passes_before_the_final_block_keep_no_state() {
        // A set that ends in a block must not cut connections opened
        // before it loaded (§23.6, §26.8): openconnect's link to the
        // relay on loopback, traffic already in the tunnel.
        let text = generate(&PfInput { direct_table: true, ..secure_input() }).unwrap();
        for line in text.lines().filter(|l| {
            l.starts_with("pass out quick on ") || l.starts_with("pass out quick to ")
        }) {
            assert!(line.ends_with(" no state"), "stateful pass before the block: {line}");
        }
    }

    #[test]
    fn split_mode_dns_servers_and_direct_table() {
        let input = PfInput {
            dns_servers: vec!["192.168.1.1".to_string(), "192.168.1.1".to_string(), "fd00::1".to_string()],
            direct_table: true,
            strict_dns: false,
            block_direct: false,
            ..secure_input()
        };
        let text = generate(&input).unwrap();
        let table = text.find("table <ac_direct> persist\n").expect("table declared");
        let first_rule = text.find("pass out quick ").unwrap();
        assert!(table < first_rule, "tables come before rules");
        assert_eq!(
            text.matches("pass out quick on en0 proto { udp tcp } to 192.168.1.1 port 53 user root no state\n").count(),
            1
        );
        assert!(text.contains("pass out quick on en0 proto { udp tcp } to fd00::1 port 53 user root no state\n"));
        let direct = text.find("pass out quick to <ac_direct> no state\n").expect("direct pass");
        assert!(direct < text.find("block drop out quick all").unwrap());
        assert!(!text.contains("pass out quick proto { udp tcp } to any port 53"), "no blanket DNS pass in split mode");
        let dns_block = text.find("block drop out quick proto { udp tcp } to any port 53").unwrap();
        assert!(dns_block < text.find("pass out quick to 192.168.0.0/16").unwrap());
        let mut bad = input.clone();
        bad.dns_servers = vec!["999.1.1.1".to_string()];
        assert_eq!(generate(&bad), Err(PfError::BadIp("999.1.1.1".to_string())));
    }

    #[test]
    fn no_table_unless_asked() {
        let text = generate(&secure_input()).unwrap();
        assert!(!text.contains("ac_direct"));
    }

    #[test]
    fn allowlist_deduplicated() {
        let input = PfInput {
            allow_networks: vec![
                "192.168.0.0/16".to_string(),
                "192.168.0.0/16".to_string(),
            ],
            ..secure_input()
        };
        let text = generate(&input).unwrap();
        assert_eq!(text.matches("to 192.168.0.0/16 no state\n").count(), 1);
    }

    #[test]
    fn validation_errors() {
        let mut bad = secure_input();
        bad.physical_if = String::new();
        assert_eq!(generate(&bad), Err(PfError::EmptyInterface));
        let mut bad = secure_input();
        bad.tunnel_if = "utun 5".to_string();
        assert_eq!(generate(&bad), Err(PfError::EmptyInterface));
        let mut bad = secure_input();
        bad.gateway_ips = vec![];
        assert_eq!(generate(&bad), Err(PfError::EmptyGateway));
        let mut bad = secure_input();
        bad.gateway_ips = vec!["999.1.1.1".to_string()];
        assert_eq!(
            generate(&bad),
            Err(PfError::BadIp("999.1.1.1".to_string()))
        );
        let mut bad = secure_input();
        bad.allow_networks = vec!["192.168.1.0/33".to_string()];
        assert_eq!(
            generate(&bad),
            Err(PfError::BadNetwork("192.168.1.0/33".to_string()))
        );
        let mut bad = secure_input();
        bad.allow_networks = vec!["not-a-cidr".to_string()];
        assert_eq!(
            generate(&bad),
            Err(PfError::BadNetwork("not-a-cidr".to_string()))
        );
    }
}
