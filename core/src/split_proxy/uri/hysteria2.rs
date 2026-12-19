//! Hysteria2 share links (`hy2://` / `hysteria2://`) and rule-line encoding.

use std::fmt;
use std::net::Ipv4Addr;

use super::{
    check_uri_bounds, is_valid_host, is_valid_sni, normalize_pin_sha256, parse_ports,
    parse_query_unique, parse_rule_fields, percent_decode, percent_encode, MAX_ECH_BYTES,
    MAX_FIELD_BYTES,
};

const DEFAULT_PORT: &str = "443";
pub(crate) const DEFAULT_HOP_SECS: u32 = 30;
const MIN_HOP_SECS: u32 = 5;
const MAX_HOP_SECS: u32 = 3600;
const MAX_MBPS: u32 = 100_000;

/// Parsed Hysteria2 server specification (rules & runtime).
#[derive(Clone, PartialEq, Eq)]
pub struct HysteriaSpec {
    pub host: String,
    pub ports: String,
    pub auth: String,
    pub sni: Option<String>,
    pub pin_sha256: Option<String>,
    pub obfs: Option<String>,
    pub obfs_password: Option<String>,
    pub ech: Option<String>,
    pub up_mbps: Option<u32>,
    pub down_mbps: Option<u32>,
    pub hop_secs: Option<u32>,
}

impl fmt::Debug for HysteriaSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Hysteria2 {}:{} (auth=***{})",
            self.host,
            self.ports,
            if self.obfs.is_some() { ", obfs=***" } else { "" }
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedHysteria {
    pub host: String,
    pub ports: String,
    pub first_port: u16,
    pub has_port_hopping: bool,
    pub auth: Option<String>,
    pub sni: Option<String>,
    pub pin_sha256: Option<String>,
    pub obfs: Option<String>,
    pub obfs_password: Option<String>,
    pub ech: Option<String>,
    pub up_mbps: Option<u32>,
    pub down_mbps: Option<u32>,
    pub hop_secs: Option<u32>,
    pub name: Option<String>,
    pub summary: String,
}

fn format_summary(
    host: &str,
    ports: &str,
    has_port_hopping: bool,
    sni: Option<&str>,
    pin_sha256: Option<&str>,
    obfs: Option<&str>,
    ech: Option<&str>,
    up_mbps: Option<u32>,
    down_mbps: Option<u32>,
    hop_secs: Option<u32>,
) -> String {
    let mut parts = vec!["Hysteria2".to_string(), format!("{host}:{ports}")];
    if has_port_hopping {
        parts.push(match hop_secs {
            Some(s) => format!("端口跳跃（每 {s} 秒）"),
            None => "端口跳跃".to_string(),
        });
    }
    if let Some(sni) = sni.filter(|s| !s.eq_ignore_ascii_case(host)) {
        parts.push(format!("SNI {sni}"));
    }
    if pin_sha256.is_some() {
        parts.push("证书指纹已固定".to_string());
    }
    if let Some(obfs) = obfs {
        parts.push(format!("{obfs} 混淆"));
    }
    if ech.is_some() {
        parts.push("ECH".to_string());
    }
    match (up_mbps, down_mbps) {
        (Some(u), Some(d)) => parts.push(format!("上 {u} / 下 {d} Mbps")),
        (Some(u), None) => parts.push(format!("上 {u} Mbps")),
        (None, Some(d)) => parts.push(format!("下 {d} Mbps")),
        (None, None) => {}
    }
    parts.join(" · ")
}

pub fn parse_uri(input: &str) -> Result<ParsedHysteria, String> {
    let trimmed = check_uri_bounds(input)?;
    let Some((scheme_raw, after_scheme)) = trimmed.split_once("://") else {
        return Err("不是有效的 Hysteria2 链接，应以 hysteria2:// 或 hy2:// 开头".into());
    };
    let scheme = scheme_raw.to_ascii_lowercase();
    if scheme.starts_with("hysteria2+realm") || scheme.starts_with("hy2+realm") {
        return Err(format!("不支持：{scheme}://（中继模式）"));
    }
    if scheme != "hysteria2" && scheme != "hy2" {
        return Err("不是有效的 Hysteria2 链接，应以 hysteria2:// 或 hy2:// 开头".into());
    }

    let (before_hash, name) = match after_scheme.split_once('#') {
        Some((rest, frag)) => {
            let decoded = percent_decode(frag).ok_or_else(|| "链接名称的百分号编码无效".to_string())?;
            let clean = decoded.trim();
            (rest, (!clean.is_empty()).then(|| clean.to_owned()))
        }
        None => (after_scheme, None),
    };
    let (before_query, query_raw) = match before_hash.split_once('?') {
        Some((rest, q)) => (rest, Some(q)),
        None => (before_hash, None),
    };
    let authority = match before_query.split_once('/') {
        Some((auth_part, path_part)) => {
            if !path_part.is_empty() {
                return Err(format!("不支持：链接路径 /{path_part}"));
            }
            auth_part
        }
        None => before_query,
    };

    let (auth, host_port) = match authority.rsplit_once('@') {
        Some((user_raw, hp)) => {
            if user_raw.is_empty() {
                return Err("@ 前面的密码是空的".into());
            }
            let decoded = percent_decode(user_raw).ok_or_else(|| "密码的百分号编码无效".to_string())?;
            if decoded.is_empty() || decoded.len() > MAX_FIELD_BYTES {
                return Err("密码无效".into());
            }
            (Some(decoded), hp)
        }
        None => (None, authority),
    };

    if host_port.starts_with('[') {
        return Err("暂不支持 IPv6 服务器地址，请用域名或 IPv4".into());
    }
    let (host, ports_raw) = match host_port.split_once(':') {
        Some((h, p)) => {
            if p.contains(':') {
                return Err("暂不支持 IPv6 服务器地址，请用域名或 IPv4".into());
            }
            (h, if p.is_empty() { DEFAULT_PORT } else { p })
        }
        None => (host_port, DEFAULT_PORT),
    };
    if !is_valid_host(host) {
        return Err("服务器地址只能是域名或 IPv4，例如 proxy.example.com 或 203.0.113.10".into());
    }
    let (first_port, has_port_hopping) = parse_ports(ports_raw)?;

    let mut sni: Option<String> = None;
    let mut pin_sha256: Option<String> = None;
    let mut obfs: Option<String> = None;
    let mut obfs_password: Option<String> = None;
    let mut ech: Option<String> = None;
    let mut up_mbps: Option<u32> = None;
    let mut down_mbps: Option<u32> = None;
    let mut hop_secs: Option<u32> = None;
    let mut seen_insecure = false;

    for (key, val) in parse_query_unique(query_raw)? {
        match key.to_ascii_lowercase().as_str() {
            "sni" => {
                if !val.is_empty() {
                    if !is_valid_sni(&val) {
                        return Err("sni 必须是有效的域名".into());
                    }
                    sni = Some(val);
                }
            }
            "pinsha256" => {
                if !val.is_empty() {
                    pin_sha256 = Some(normalize_pin_sha256(&val)?);
                }
            }
            "insecure" | "allowinsecure" => {
                if seen_insecure {
                    return Err("参数 insecure / allowInsecure 重复出现".into());
                }
                seen_insecure = true;
                match val.to_ascii_lowercase().as_str() {
                    "1" | "true" | "yes" => {
                        return Err("不支持跳过证书校验（insecure=1），自签证书请改用 pinSHA256 指纹".into());
                    }
                    "" | "0" | "false" | "no" => {}
                    _ => return Err(format!("{key} 参数值无效：{val}")),
                }
            }
            "obfs" => {
                if !val.is_empty() {
                    let lower = val.to_ascii_lowercase();
                    if lower != "salamander" && lower != "gecko" {
                        return Err(format!("不支持：obfs={val}（仅支持 salamander 和 gecko）"));
                    }
                    obfs = Some(lower);
                }
            }
            "obfs-password" => {
                if !val.is_empty() {
                    if val.len() > MAX_FIELD_BYTES {
                        return Err("obfs-password 无效".into());
                    }
                    obfs_password = Some(val);
                }
            }
            "ech" => {
                if !val.is_empty() {
                    if val.len() > MAX_ECH_BYTES || !val.bytes().all(|b| b.is_ascii_graphic()) {
                        return Err("ech 参数格式不对".into());
                    }
                    ech = Some(val);
                }
            }
            "upmbps" => {
                if !val.is_empty() {
                    let n: u32 = val.parse().ok().filter(|&n| (1..=MAX_MBPS).contains(&n))
                        .ok_or_else(|| format!("upmbps 应为 1–{MAX_MBPS} 之间的整数"))?;
                    up_mbps = Some(n);
                }
            }
            "downmbps" => {
                if !val.is_empty() {
                    let n: u32 = val.parse().ok().filter(|&n| (1..=MAX_MBPS).contains(&n))
                        .ok_or_else(|| format!("downmbps 应为 1–{MAX_MBPS} 之间的整数"))?;
                    down_mbps = Some(n);
                }
            }
            "hop" => {
                if !val.is_empty() {
                    let n: u32 = val.parse().ok().ok_or_else(|| "hop 应为整数（秒）".to_string())?;
                    if n < MIN_HOP_SECS {
                        return Err(format!("端口跳跃间隔（hop）至少 {MIN_HOP_SECS} 秒"));
                    }
                    if n > MAX_HOP_SECS {
                        return Err(format!("端口跳跃间隔（hop）最多 {MAX_HOP_SECS} 秒"));
                    }
                    hop_secs = Some(n);
                }
            }
            "ca" | "cafile" => return Err("不支持：自定义 CA 文件（请改用 pinSHA256 指纹）".into()),
            "client-cert" | "client-key" | "mtls" => return Err("不支持：客户端证书（mTLS）".into()),
            _ => return Err(format!("不支持：{key}")),
        }
    }

    if obfs.is_none() && obfs_password.is_some() {
        return Err("写了 obfs-password 但没指定 obfs 混淆类型".into());
    }
    if host.parse::<Ipv4Addr>().is_ok() && sni.is_none() && pin_sha256.is_none() {
        return Err("服务器写成 IP 且没填 sni 时，必须带 pinSHA256 证书指纹".into());
    }

    Ok(ParsedHysteria {
        summary: format_summary(
            host, ports_raw, has_port_hopping, sni.as_deref(), pin_sha256.as_deref(),
            obfs.as_deref(), ech.as_deref(), up_mbps, down_mbps, hop_secs,
        ),
        host: host.to_owned(),
        ports: ports_raw.to_owned(),
        first_port,
        has_port_hopping,
        auth,
        sni,
        pin_sha256,
        obfs,
        obfs_password,
        ech,
        up_mbps,
        down_mbps,
        hop_secs,
        name,
    })
}

impl HysteriaSpec {
    pub fn parse_rule_line(text: &str) -> Option<Self> {
        let mut parts = text.split_whitespace();
        if parts.next()? != "hysteria2" {
            return None;
        }
        let host = percent_decode(parts.next()?)?;
        if !is_valid_host(&host) {
            return None;
        }
        let ports = percent_decode(parts.next()?)?;
        let _ = parse_ports(&ports).ok()?;

        let mut auth = None;
        let mut sni = None;
        let mut pin_sha256 = None;
        let mut obfs = None;
        let mut obfs_password = None;
        let mut ech = None;
        let mut up_mbps = None;
        let mut down_mbps = None;
        let mut hop_secs = None;

        let fields = parse_rule_fields(parts, |k| match k {
            "auth" => Some("auth"),
            "sni" => Some("sni"),
            "pin" | "pinSHA256" => Some("pin"),
            "obfs" => Some("obfs"),
            "obfs_password" | "obfs-password" => Some("obfs_password"),
            "ech" => Some("ech"),
            "upmbps" => Some("upmbps"),
            "downmbps" => Some("downmbps"),
            "hop" => Some("hop"),
            _ => None,
        })?;
        for (k, v) in fields {
            match k {
                "auth" if !v.is_empty() && v.len() <= MAX_FIELD_BYTES => auth = Some(v),
                "sni" if is_valid_sni(&v) => sni = Some(v),
                "pin" => pin_sha256 = Some(normalize_pin_sha256(&v).ok()?),
                "obfs" => {
                    let lower = v.to_ascii_lowercase();
                    if lower != "salamander" && lower != "gecko" {
                        return None;
                    }
                    obfs = Some(lower);
                }
                "obfs_password" if !v.is_empty() && v.len() <= MAX_FIELD_BYTES => {
                    obfs_password = Some(v);
                }
                "ech" if !v.is_empty() && v.len() <= MAX_ECH_BYTES && v.bytes().all(|b| b.is_ascii_graphic()) => {
                    ech = Some(v);
                }
                "upmbps" => up_mbps = Some(v.parse::<u32>().ok().filter(|&n| (1..=MAX_MBPS).contains(&n))?),
                "downmbps" => down_mbps = Some(v.parse::<u32>().ok().filter(|&n| (1..=MAX_MBPS).contains(&n))?),
                "hop" => hop_secs = Some(v.parse::<u32>().ok().filter(|&n| (MIN_HOP_SECS..=MAX_HOP_SECS).contains(&n))?),
                _ => return None,
            }
        }
        let auth = auth?;
        if obfs.is_some() != obfs_password.is_some() {
            return None;
        }
        if host.parse::<Ipv4Addr>().is_ok() && sni.is_none() && pin_sha256.is_none() {
            return None;
        }
        Some(HysteriaSpec {
            host, ports, auth, sni, pin_sha256, obfs, obfs_password, ech, up_mbps, down_mbps, hop_secs,
        })
    }

    pub fn to_rule_line(&self) -> String {
        let mut fields = vec![
            "hysteria2".to_string(),
            percent_encode(&self.host),
            percent_encode(&self.ports),
            format!("auth={}", percent_encode(&self.auth)),
        ];
        if let Some(sni) = &self.sni { fields.push(format!("sni={}", percent_encode(sni))); }
        if let Some(pin) = &self.pin_sha256 { fields.push(format!("pin={pin}")); }
        if let Some(obfs) = &self.obfs { fields.push(format!("obfs={obfs}")); }
        if let Some(pw) = &self.obfs_password { fields.push(format!("obfs_password={}", percent_encode(pw))); }
        if let Some(ech) = &self.ech { fields.push(format!("ech={}", percent_encode(ech))); }
        if let Some(u) = self.up_mbps { fields.push(format!("upmbps={u}")); }
        if let Some(d) = self.down_mbps { fields.push(format!("downmbps={d}")); }
        if let Some(h) = self.hop_secs { fields.push(format!("hop={h}")); }
        fields.join(" ")
    }

    pub fn has_port_hopping(&self) -> bool {
        parse_ports(&self.ports).is_ok_and(|(_, hop)| hop)
    }

    pub fn server_name(&self) -> Option<&str> {
        self.sni.as_deref().or_else(|| self.host.parse::<Ipv4Addr>().is_err().then_some(self.host.as_str()))
    }
}
