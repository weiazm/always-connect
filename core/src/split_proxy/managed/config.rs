//! Unified managed proxy spec and strict allow-listed sing-box JSON generator
//! (spec/sing-box-proxy.md §2.3, §3, §5).

use std::fmt;
use std::net::Ipv4Addr;

use serde_json::{json, Map, Value};

use crate::split_proxy::uri::{
    anytls::AnyTlsSpec,
    base64_encode_std,
    hex_decode_32,
    hysteria2::{HysteriaSpec, DEFAULT_HOP_SECS},
    parse_ports,
    ss2022::Ss2022Spec,
    trojan::TrojanSpec,
    tuic::TuicSpec,
    vless::VlessRealitySpec,
    vmess::VmessWsSpec,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ManagedKind {
    Trojan,
    Hysteria2,
    Vless,
    AnyTls,
    Ss2022,
    Tuic,
    Vmess,
}

impl ManagedKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ManagedKind::Trojan => "trojan",
            ManagedKind::Hysteria2 => "hysteria2",
            ManagedKind::Vless => "vless",
            ManagedKind::AnyTls => "anytls",
            ManagedKind::Ss2022 => "ss2022",
            ManagedKind::Tuic => "tuic",
            ManagedKind::Vmess => "vmess",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            ManagedKind::Trojan => "Trojan",
            ManagedKind::Hysteria2 => "Hysteria2",
            ManagedKind::Vless => "VLESS-Reality",
            ManagedKind::AnyTls => "AnyTLS",
            ManagedKind::Ss2022 => "SS2022",
            ManagedKind::Tuic => "TUIC",
            ManagedKind::Vmess => "VMess-WS",
        }
    }

    pub fn carries_udp(self) -> bool {
        !matches!(self, ManagedKind::Vmess)
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum ManagedSpec {
    Trojan(TrojanSpec),
    Hysteria2(HysteriaSpec),
    Vless(VlessRealitySpec),
    AnyTls(AnyTlsSpec),
    Ss2022(Ss2022Spec),
    Tuic(TuicSpec),
    Vmess(VmessWsSpec),
}

impl fmt::Debug for ManagedSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ManagedSpec::Trojan(s) => fmt::Debug::fmt(s, f),
            ManagedSpec::Hysteria2(s) => fmt::Debug::fmt(s, f),
            ManagedSpec::Vless(s) => fmt::Debug::fmt(s, f),
            ManagedSpec::AnyTls(s) => fmt::Debug::fmt(s, f),
            ManagedSpec::Ss2022(s) => fmt::Debug::fmt(s, f),
            ManagedSpec::Tuic(s) => fmt::Debug::fmt(s, f),
            ManagedSpec::Vmess(s) => fmt::Debug::fmt(s, f),
        }
    }
}

impl ManagedSpec {
    pub fn kind(&self) -> ManagedKind {
        match self {
            ManagedSpec::Trojan(_) => ManagedKind::Trojan,
            ManagedSpec::Hysteria2(_) => ManagedKind::Hysteria2,
            ManagedSpec::Vless(_) => ManagedKind::Vless,
            ManagedSpec::AnyTls(_) => ManagedKind::AnyTls,
            ManagedSpec::Ss2022(_) => ManagedKind::Ss2022,
            ManagedSpec::Tuic(_) => ManagedKind::Tuic,
            ManagedSpec::Vmess(_) => ManagedKind::Vmess,
        }
    }

    pub fn host(&self) -> &str {
        match self {
            ManagedSpec::Trojan(s) => &s.host,
            ManagedSpec::Hysteria2(s) => &s.host,
            ManagedSpec::Vless(s) => &s.host,
            ManagedSpec::AnyTls(s) => &s.host,
            ManagedSpec::Ss2022(s) => &s.host,
            ManagedSpec::Tuic(s) => &s.host,
            ManagedSpec::Vmess(s) => &s.host,
        }
    }

    pub fn port_spec(&self) -> String {
        match self {
            ManagedSpec::Trojan(s) => s.port.to_string(),
            ManagedSpec::Hysteria2(s) => s.ports.clone(),
            ManagedSpec::Vless(s) => s.port.to_string(),
            ManagedSpec::AnyTls(s) => s.port.to_string(),
            ManagedSpec::Ss2022(s) => s.port.to_string(),
            ManagedSpec::Tuic(s) => s.port.to_string(),
            ManagedSpec::Vmess(s) => s.port.to_string(),
        }
    }

    pub fn allows_via_cisco(&self) -> bool {
        match self {
            ManagedSpec::Trojan(s) => s.via_cisco,
            ManagedSpec::Vless(s) => s.via_cisco,
            ManagedSpec::AnyTls(s) => s.via_cisco,
            ManagedSpec::Ss2022(s) => s.via_cisco,
            ManagedSpec::Vmess(s) => s.via_cisco,
            // QUIC/UDP protocols exceed the VPN tunnel MTU (1230 B, DESIGN §70.6).
            ManagedSpec::Hysteria2(_) | ManagedSpec::Tuic(_) => false,
        }
    }

    pub fn parse_rule_line(line: &str) -> Option<Self> {
        let first = line.split_whitespace().next()?;
        match first {
            "trojan" => TrojanSpec::parse_rule_line(line).map(ManagedSpec::Trojan),
            "hysteria2" => HysteriaSpec::parse_rule_line(line).map(ManagedSpec::Hysteria2),
            "vless" => VlessRealitySpec::parse_rule_line(line).map(ManagedSpec::Vless),
            "anytls" => AnyTlsSpec::parse_rule_line(line).map(ManagedSpec::AnyTls),
            "ss2022" => Ss2022Spec::parse_rule_line(line).map(ManagedSpec::Ss2022),
            "tuic" => TuicSpec::parse_rule_line(line).map(ManagedSpec::Tuic),
            "vmess" => VmessWsSpec::parse_rule_line(line).map(ManagedSpec::Vmess),
            _ => None,
        }
    }

    pub fn to_rule_line(&self) -> String {
        match self {
            ManagedSpec::Trojan(s) => s.to_rule_line(),
            ManagedSpec::Hysteria2(s) => s.to_rule_line(),
            ManagedSpec::Vless(s) => s.to_rule_line(),
            ManagedSpec::AnyTls(s) => s.to_rule_line(),
            ManagedSpec::Ss2022(s) => s.to_rule_line(),
            ManagedSpec::Tuic(s) => s.to_rule_line(),
            ManagedSpec::Vmess(s) => s.to_rule_line(),
        }
    }
}

/// One local SOCKS5 entrance -> one isolated outbound inside the shared engine process.
#[derive(Clone, Debug)]
pub struct BuiltEntrance {
    pub inbound_tag: String,
    pub outbound_tag: String,
    pub listen_port: u16,
    pub username: String,
    pub password: String,
    pub resolved_ip: Ipv4Addr,
    pub bind_interface: Option<String>,
    pub spec: ManagedSpec,
}

fn tls_pin_option(pin_hex: &str) -> Option<Value> {
    let bytes = hex_decode_32(pin_hex)?;
    Some(json!([base64_encode_std(&bytes)]))
}

fn build_standard_tls(
    server_name: Option<&str>,
    pin_sha256: Option<&str>,
    alpn: &[String],
    ech: Option<&str>,
    handshake_timeout: &str,
) -> Value {
    let mut tls = Map::new();
    tls.insert("enabled".into(), Value::Bool(true));
    tls.insert("handshake_timeout".into(), Value::String(handshake_timeout.into()));
    if let Some(sni) = server_name {
        tls.insert("server_name".into(), Value::String(sni.to_owned()));
    } else {
        tls.insert("disable_sni".into(), Value::Bool(true));
    }
    if let Some(pin) = pin_sha256.and_then(tls_pin_option) {
        tls.insert("certificate_sha256".into(), pin);
    }
    if !alpn.is_empty() {
        tls.insert("alpn".into(), json!(alpn));
    }
    if let Some(ech) = ech {
        let mut ech_obj = Map::new();
        ech_obj.insert("enabled".into(), Value::Bool(true));
        if ech.contains("BEGIN ECH CONFIGS") {
            ech_obj.insert("config".into(), json!([ech]));
        } else if crate::split_proxy::uri::base64_decode(ech).is_some() && !ech.contains('.') {
            let pem = format!("-----BEGIN ECH CONFIGS-----\n{ech}\n-----END ECH CONFIGS-----");
            ech_obj.insert("config".into(), json!([pem]));
        } else {
            ech_obj.insert("query_server_name".into(), Value::String(ech.to_owned()));
        }
        tls.insert("ech".into(), Value::Object(ech_obj));
    }
    Value::Object(tls)
}

/// Converts a Hysteria2 port list (`443,20000-50000`) to sing-box `server_ports` (`["443:443","20000:50000"]`).
fn hysteria_server_ports(ports: &str) -> Vec<String> {
    ports
        .split(',')
        .map(|seg| {
            if let Some((a, b)) = seg.split_once('-') {
                format!("{a}:{b}")
            } else {
                format!("{seg}:{seg}")
            }
        })
        .collect()
}

fn build_outbound(e: &BuiltEntrance) -> Value {
    let mut out = Map::new();
    out.insert("tag".into(), Value::String(e.outbound_tag.clone()));
    out.insert("server".into(), Value::String(e.resolved_ip.to_string()));
    if let Some(iface) = &e.bind_interface {
        out.insert("bind_interface".into(), Value::String(iface.clone()));
    }
    match &e.spec {
        ManagedSpec::Trojan(s) => {
            out.insert("type".into(), Value::String("trojan".into()));
            out.insert("server_port".into(), json!(s.port));
            out.insert("password".into(), Value::String(s.password.clone()));
            out.insert("connect_timeout".into(), Value::String("4s".into()));
            out.insert("spare_idle_timeout".into(), Value::String("30s".into()));
            out.insert(
                "tls".into(),
                build_standard_tls(s.server_name(), s.pin_sha256.as_deref(), &[], None, "5s"),
            );
        }
        ManagedSpec::Hysteria2(s) => {
            out.insert("type".into(), Value::String("hysteria2".into()));
            if let Ok((first, hopping)) = parse_ports(&s.ports) {
                if hopping {
                    out.insert("server_ports".into(), json!(hysteria_server_ports(&s.ports)));
                    let hop = s.hop_secs.unwrap_or(DEFAULT_HOP_SECS);
                    out.insert("hop_interval".into(), Value::String(format!("{hop}s")));
                } else {
                    out.insert("server_port".into(), json!(first));
                }
            }
            out.insert("password".into(), Value::String(s.auth.clone()));
            if let Some(up) = s.up_mbps {
                out.insert("up_mbps".into(), json!(up));
            }
            if let Some(down) = s.down_mbps {
                out.insert("down_mbps".into(), json!(down));
            }
            if let (Some(obfs), Some(pw)) = (&s.obfs, &s.obfs_password) {
                out.insert("obfs".into(), json!({ "type": obfs, "password": pw }));
            }
            out.insert(
                "tls".into(),
                build_standard_tls(s.server_name(), s.pin_sha256.as_deref(), &[], s.ech.as_deref(), "4s"),
            );
        }
        ManagedSpec::Vless(s) => {
            out.insert("type".into(), Value::String("vless".into()));
            out.insert("server_port".into(), json!(s.port));
            out.insert("uuid".into(), Value::String(s.uuid.clone()));
            out.insert("packet_encoding".into(), Value::String("xudp".into()));
            out.insert("connect_timeout".into(), Value::String("4s".into()));
            if let Some(flow) = &s.flow {
                out.insert("flow".into(), Value::String(flow.clone()));
            }
            let mut reality = Map::new();
            reality.insert("enabled".into(), Value::Bool(true));
            reality.insert("public_key".into(), Value::String(s.public_key.clone()));
            if let Some(sid) = &s.short_id {
                reality.insert("short_id".into(), Value::String(sid.clone()));
            }
            out.insert(
                "tls".into(),
                json!({
                    "enabled": true,
                    "handshake_timeout": "5s",
                    "server_name": s.sni,
                    "utls": { "enabled": true, "fingerprint": s.fingerprint },
                    "reality": Value::Object(reality),
                }),
            );
        }
        ManagedSpec::AnyTls(s) => {
            out.insert("type".into(), Value::String("anytls".into()));
            out.insert("server_port".into(), json!(s.port));
            out.insert("password".into(), Value::String(s.password.clone()));
            out.insert("connect_timeout".into(), Value::String("4s".into()));
            out.insert("idle_session_check_interval".into(), Value::String("30s".into()));
            out.insert("idle_session_timeout".into(), Value::String("30s".into()));
            out.insert("min_idle_session".into(), json!(0));
            out.insert(
                "tls".into(),
                build_standard_tls(s.server_name(), s.pin_sha256.as_deref(), &[], None, "5s"),
            );
        }
        ManagedSpec::Ss2022(s) => {
            out.insert("type".into(), Value::String("shadowsocks".into()));
            out.insert("server_port".into(), json!(s.port));
            out.insert("method".into(), Value::String(s.method.clone()));
            out.insert("password".into(), Value::String(s.password.clone()));
            out.insert("connect_timeout".into(), Value::String("4s".into()));
        }
        ManagedSpec::Tuic(s) => {
            out.insert("type".into(), Value::String("tuic".into()));
            out.insert("server_port".into(), json!(s.port));
            out.insert("uuid".into(), Value::String(s.uuid.clone()));
            out.insert("password".into(), Value::String(s.password.clone()));
            if let Some(cc) = &s.congestion_control {
                out.insert("congestion_control".into(), Value::String(cc.clone()));
            }
            if let Some(mode) = &s.udp_relay_mode {
                out.insert("udp_relay_mode".into(), Value::String(mode.clone()));
            }
            let alpn: Vec<String> = if s.alpn.is_empty() {
                vec!["h3".into()]
            } else {
                s.alpn.clone()
            };
            out.insert(
                "tls".into(),
                build_standard_tls(s.server_name(), s.pin_sha256.as_deref(), &alpn, None, "4s"),
            );
        }
        ManagedSpec::Vmess(s) => {
            out.insert("type".into(), Value::String("vmess".into()));
            out.insert("server_port".into(), json!(s.port));
            out.insert("uuid".into(), Value::String(s.uuid.clone()));
            out.insert("security".into(), Value::String(s.security.clone()));
            out.insert("alter_id".into(), json!(0));
            out.insert("connect_timeout".into(), Value::String("4s".into()));
            let mut ws = Map::new();
            ws.insert("type".into(), Value::String("ws".into()));
            ws.insert("path".into(), Value::String(s.ws_path.clone()));
            if let Some(wh) = &s.ws_host {
                ws.insert("headers".into(), json!({ "Host": wh }));
            }
            out.insert("transport".into(), Value::Object(ws));
            if s.tls {
                out.insert(
                    "tls".into(),
                    build_standard_tls(s.server_name(), s.pin_sha256.as_deref(), &[], None, "5s"),
                );
            }
        }
    }
    Value::Object(out)
}

/// Builds the complete allow-listed sing-box JSON config delivered over stdin.
/// Every inbound binds 127.0.0.1 with unique credentials and routes only to its
/// own outbound; `final` is `reject` (block) with zero direct outbound.
pub fn build_engine_config(entrances: &[BuiltEntrance]) -> String {
    let mut inbounds = Vec::with_capacity(entrances.len());
    let mut outbounds = Vec::with_capacity(entrances.len() + 1);
    let mut rules = Vec::with_capacity(entrances.len());

    outbounds.push(json!({ "type": "block", "tag": "reject" }));

    for e in entrances {
        inbounds.push(json!({
            "type": "socks",
            "tag": e.inbound_tag,
            "listen": "127.0.0.1",
            "listen_port": e.listen_port,
            "users": [{
                "username": e.username,
                "password": e.password,
            }],
        }));
        outbounds.push(build_outbound(e));
        rules.push(json!({
            "inbound": [e.inbound_tag],
            "outbound": e.outbound_tag,
        }));
    }

    json!({
        "log": {
            "level": "warn",
            "timestamp": false
        },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {
            "rules": rules,
            "final": "reject"
        }
    })
    .to_string()
}
