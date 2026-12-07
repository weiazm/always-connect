use std::fmt;
use std::net::Ipv4Addr;

const DEFAULT_PORT: &str = "443";
const DEFAULT_HOP_SECS: u32 = 30;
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

/// Never print passwords in logs or panics.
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

/// Parsed URI result for the App's editor (`ac_proxy_link_parse`).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ParsedUri {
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

// MARK: - Validation & URI parsing

fn percent_decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = std::str::from_utf8(bytes.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

pub fn percent_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for &b in text.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn is_valid_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if host.parse::<Ipv4Addr>().is_ok() {
        return true;
    }
    if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

/// Validates a Hysteria2 port specification (`443`, `443,5000-6000`, `20000-50000`).
/// Returns `(first_port, has_port_hopping)`.
pub fn parse_ports(spec: &str) -> Result<(u16, bool), String> {
    if spec.is_empty() || spec.len() > 128 {
        return Err("端口格式不对，例如 443 或 20000-50000".into());
    }
    let mut first: Option<u16> = None;
    let mut hopping = false;
    let mut segments = 0usize;
    for part in spec.split(',') {
        segments += 1;
        if part.is_empty() || segments > 32 {
            return Err("端口格式不对，例如 443 或 443,5000-6000".into());
        }
        if let Some((a, b)) = part.split_once('-') {
            if b.contains('-') {
                return Err("端口范围格式不对，应为 起始-结束".into());
            }
            let start: u16 = a.parse().ok().filter(|&p| p > 0)
                .ok_or_else(|| "端口是 1–65535 之间的数字".to_string())?;
            let end: u16 = b.parse().ok().filter(|&p| p > 0)
                .ok_or_else(|| "端口是 1–65535 之间的数字".to_string())?;
            if start > end {
                return Err(format!("端口范围 {start}-{end} 的起始端口大于结束端口"));
            }
            if first.is_none() {
                first = Some(start);
            }
            if start != end {
                hopping = true;
            }
        } else {
            let p: u16 = part.parse().ok().filter(|&p| p > 0)
                .ok_or_else(|| "端口是 1–65535 之间的数字".to_string())?;
            if first.is_none() {
                first = Some(p);
            }
        }
    }
    if segments > 1 {
        hopping = true;
    }
    Ok((first.unwrap_or(443), hopping))
}

/// Checks whether a numeric port matches a Hysteria2 ports spec (for connections page).
pub fn port_in_spec(spec: &str, port: u16) -> bool {
    for part in spec.split(',') {
        if let Some((a, b)) = part.split_once('-') {
            if let (Ok(s), Ok(e)) = (a.parse::<u16>(), b.parse::<u16>()) {
                if s <= port && port <= e {
                    return true;
                }
            }
        } else if part.parse::<u16>().ok() == Some(port) {
            return true;
        }
    }
    false
}

/// Normalizes a SHA-256 certificate pin (`AA:BB:...`, `sha256/...`, or plain hex)
/// into 64 lowercase hex characters.
pub fn normalize_pin_sha256(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("sha256/")
        .or_else(|| trimmed.strip_prefix("SHA256/"))
        .unwrap_or(trimmed);
    let hex: String = stripped
        .chars()
        .filter(|c| !matches!(c, ':' | '-' | ' '))
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("pinSHA256 格式不对，应为 64 位十六进制指纹".into());
    }
    Ok(hex)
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
    let mut parts = Vec::new();
    parts.push("Hysteria2".to_string());
    if has_port_hopping {
        parts.push(format!("{host}:{ports}"));
        let hop_text = match hop_secs {
            Some(s) => format!("端口跳跃（每 {s} 秒）"),
            None => "端口跳跃".to_string(),
        };
        parts.push(hop_text);
    } else {
        parts.push(format!("{host}:{ports}"));
    }
    if let Some(sni) = sni {
        if !sni.eq_ignore_ascii_case(host) {
            parts.push(format!("SNI {sni}"));
        }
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

/// Parses a `hysteria2://` or `hy2://` share link (DESIGN §七十 / URI-Scheme).
/// `auth` and `obfs_password` may be omitted here so the editor can keep
/// already-saved keychain secrets when editing other fields; callers creating
/// a new proxy require them.
pub fn parse_uri(input: &str) -> Result<ParsedUri, String> {
    let trimmed = input.trim();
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

    // Fragment (#name)
    let (before_hash, name) = match after_scheme.split_once('#') {
        Some((rest, frag)) => {
            let decoded = percent_decode(frag).ok_or_else(|| "链接名称的百分号编码无效".to_string())?;
            let clean = decoded.trim();
            (rest, (!clean.is_empty()).then(|| clean.to_owned()))
        }
        None => (after_scheme, None),
    };

    // Query (?k=v&...)
    let (before_query, query_raw) = match before_hash.split_once('?') {
        Some((rest, q)) => (rest, Some(q)),
        None => (before_hash, None),
    };

    // Authority and optional path (only empty or "/" allowed)
    let authority = match before_query.split_once('/') {
        Some((auth_part, path_part)) => {
            if !path_part.is_empty() {
                return Err(format!("不支持：链接路径 /{path_part}"));
            }
            auth_part
        }
        None => before_query,
    };

    // Userinfo (auth@) — rsplit_once because passwords rarely contain unencoded @,
    // and host never contains @.
    let (auth, host_port) = match authority.rsplit_once('@') {
        Some((user_raw, hp)) => {
            if user_raw.is_empty() {
                return Err("@ 前面的密码是空的".into());
            }
            let decoded = percent_decode(user_raw).ok_or_else(|| "密码的百分号编码无效".to_string())?;
            if decoded.is_empty() || decoded.len() > 1024 || decoded.contains('\0') {
                return Err("密码无效".into());
            }
            (Some(decoded), hp)
        }
        None => (None, authority),
    };

    // Host and optional ports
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

    // Query parameters
    let mut sni: Option<String> = None;
    let mut pin_sha256: Option<String> = None;
    let mut obfs: Option<String> = None;
    let mut obfs_password: Option<String> = None;
    let mut ech: Option<String> = None;
    let mut up_mbps: Option<u32> = None;
    let mut down_mbps: Option<u32> = None;
    let mut hop_secs: Option<u32> = None;

    if let Some(q) = query_raw {
        for pair in q.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (raw_k, raw_v) = pair.split_once('=').unwrap_or((pair, ""));
            let key = percent_decode(raw_k).ok_or_else(|| "链接参数的百分号编码无效".to_string())?;
            let val = percent_decode(raw_v).ok_or_else(|| format!("参数 {key} 的百分号编码无效"))?;
            match key.to_ascii_lowercase().as_str() {
                "sni" => {
                    if !val.is_empty() {
                        if !is_valid_host(&val) || val.parse::<Ipv4Addr>().is_ok() {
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
                "insecure" => {
                    match val.to_ascii_lowercase().as_str() {
                        "1" | "true" | "yes" => {
                            return Err("不支持跳过证书校验（insecure=1），自签证书请改用 pinSHA256 指纹".into());
                        }
                        "" | "0" | "false" | "no" => {}
                        _ => return Err(format!("insecure 参数值无效：{val}")),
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
                        if val.len() > 1024 || val.contains('\0') {
                            return Err("obfs-password 无效".into());
                        }
                        obfs_password = Some(val);
                    }
                }
                "ech" => {
                    if !val.is_empty() {
                        if val.len() > 4096 || !val.bytes().all(|b| b.is_ascii_graphic()) {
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
                        let n: u32 = val.parse().ok()
                            .ok_or_else(|| "hop 应为整数（秒）".to_string())?;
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
                "fastopen" | "init-stream-receive-window" | "max-stream-receive-window"
                | "init-conn-receive-window" | "max-conn-receive-window" | "max-idle-timeout"
                | "keepalive-period" | "mport" => {
                    return Err(format!("不支持：{key}"));
                }
                _ => {
                    return Err(format!("不支持：{key}"));
                }
            }
        }
    }

    if obfs.is_none() && obfs_password.is_some() {
        return Err("写了 obfs-password 但没指定 obfs 混淆类型".into());
    }
    if host.parse::<Ipv4Addr>().is_ok() && sni.is_none() && pin_sha256.is_none() {
        return Err("服务器写成 IP 且没填 sni 时，必须带 pinSHA256 证书指纹".into());
    }

    let summary = format_summary(
        host,
        ports_raw,
        has_port_hopping,
        sni.as_deref(),
        pin_sha256.as_deref(),
        obfs.as_deref(),
        ech.as_deref(),
        up_mbps,
        down_mbps,
        hop_secs,
    );

    Ok(ParsedUri {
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
        summary,
    })
}

impl HysteriaSpec {
    /// Parses `"hysteria2 <host> <ports> <key=value ...>"` (percent-encoded values)
    /// as sent in the split rule text.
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

        let mut auth: Option<String> = None;
        let mut sni: Option<String> = None;
        let mut pin_sha256: Option<String> = None;
        let mut obfs: Option<String> = None;
        let mut obfs_password: Option<String> = None;
        let mut ech: Option<String> = None;
        let mut up_mbps: Option<u32> = None;
        let mut down_mbps: Option<u32> = None;
        let mut hop_secs: Option<u32> = None;

        for kv in parts {
            let (k, raw_v) = kv.split_once('=')?;
            let v = percent_decode(raw_v)?;
            match k {
                "auth" => {
                    if v.is_empty() || v.contains('\0') {
                        return None;
                    }
                    auth = Some(v);
                }
                "sni" => {
                    if !is_valid_host(&v) || v.parse::<Ipv4Addr>().is_ok() {
                        return None;
                    }
                    sni = Some(v);
                }
                "pin" | "pinSHA256" => {
                    pin_sha256 = Some(normalize_pin_sha256(&v).ok()?);
                }
                "obfs" => {
                    let lower = v.to_ascii_lowercase();
                    if lower != "salamander" && lower != "gecko" {
                        return None;
                    }
                    obfs = Some(lower);
                }
                "obfs_password" | "obfs-password" => {
                    if v.is_empty() || v.contains('\0') {
                        return None;
                    }
                    obfs_password = Some(v);
                }
                "ech" => {
                    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_graphic()) {
                        return None;
                    }
                    ech = Some(v);
                }
                "upmbps" => {
                    up_mbps = Some(v.parse::<u32>().ok().filter(|&n| (1..=MAX_MBPS).contains(&n))?);
                }
                "downmbps" => {
                    down_mbps = Some(v.parse::<u32>().ok().filter(|&n| (1..=MAX_MBPS).contains(&n))?);
                }
                "hop" => {
                    hop_secs = Some(v.parse::<u32>().ok().filter(|&n| (MIN_HOP_SECS..=MAX_HOP_SECS).contains(&n))?);
                }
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
            host,
            ports,
            auth,
            sni,
            pin_sha256,
            obfs,
            obfs_password,
            ech,
            up_mbps,
            down_mbps,
            hop_secs,
        })
    }

    pub fn to_rule_line(&self) -> String {
        let mut fields = vec![
            "hysteria2".to_string(),
            percent_encode(&self.host),
            percent_encode(&self.ports),
            format!("auth={}", percent_encode(&self.auth)),
        ];
        if let Some(sni) = &self.sni {
            fields.push(format!("sni={}", percent_encode(sni)));
        }
        if let Some(pin) = &self.pin_sha256 {
            fields.push(format!("pin={pin}"));
        }
        if let Some(obfs) = &self.obfs {
            fields.push(format!("obfs={obfs}"));
        }
        if let Some(pw) = &self.obfs_password {
            fields.push(format!("obfs_password={}", percent_encode(pw)));
        }
        if let Some(ech) = &self.ech {
            fields.push(format!("ech={}", percent_encode(ech)));
        }
        if let Some(u) = self.up_mbps {
            fields.push(format!("upmbps={u}"));
        }
        if let Some(d) = self.down_mbps {
            fields.push(format!("downmbps={d}"));
        }
        if let Some(h) = self.hop_secs {
            fields.push(format!("hop={h}"));
        }
        fields.join(" ")
    }

    pub fn has_port_hopping(&self) -> bool {
        parse_ports(&self.ports).is_ok_and(|(_, hop)| hop)
    }

    /// Generates the official Hysteria2 client JSON config.
    /// Uses the already-resolved IPv4 in `server` and keeps the original hostname
    /// (or explicit `sni`) in `tls.sni`, so the client never queries DNS itself.
    pub fn client_config_json(
        &self,
        resolved_ip: Ipv4Addr,
        socks_port: u16,
        socks_user: &str,
        socks_pass: &str,
    ) -> String {
        let mut tls = serde_json::Map::new();
        // In Go's crypto/tls (used by official Hysteria2), VerifyPeerCertificate
        // runs after standard chain verification unless InsecureSkipVerify is
        // true. User links with insecure=1 are always refused; when pinSHA256
        // is set, enabling tls.insecure lets self-signed certs reach Hysteria2's
        // VerifyPeerCertificate, which strictly enforces exact SHA-256 pin match.
        // Without pinSHA256, tls.insecure is always false (strict CA + SNI).
        tls.insert("insecure".into(), serde_json::Value::Bool(self.pin_sha256.is_some()));
        let effective_sni = self
            .sni
            .as_deref()
            .or_else(|| (self.host.parse::<Ipv4Addr>().is_err()).then_some(self.host.as_str()));
        if let Some(sni) = effective_sni {
            tls.insert("sni".into(), serde_json::Value::String(sni.to_owned()));
        }
        if let Some(pin) = &self.pin_sha256 {
            tls.insert("pinSHA256".into(), serde_json::Value::String(pin.clone()));
        }
        if let Some(ech) = &self.ech {
            tls.insert("ech".into(), serde_json::Value::String(ech.clone()));
        }

        let mut root = serde_json::Map::new();
        root.insert("server".into(), serde_json::Value::String(format!("{resolved_ip}:{}", self.ports)));
        root.insert("auth".into(), serde_json::Value::String(self.auth.clone()));
        root.insert("tls".into(), serde_json::Value::Object(tls));
        root.insert("lazy".into(), serde_json::Value::Bool(false));
        // Fast open (§70.7): answer the app at once and send its request
        // with the first data. Without it every new connection waited for
        // the server's reply, and servers that look at the first data
        // before connecting (sniffing) answer only after a timeout: about
        // 1 s per connection measured, 130-200 ms with it.
        root.insert("fastOpen".into(), serde_json::Value::Bool(true));
        root.insert(
            "socks5".into(),
            serde_json::json!({
                "listen": format!("127.0.0.1:{socks_port}"),
                "username": socks_user,
                "password": socks_pass,
                "disableUDP": false,
            }),
        );

        if let (Some(obfs), Some(pw)) = (&self.obfs, &self.obfs_password) {
            if obfs == "salamander" {
                root.insert(
                    "obfs".into(),
                    serde_json::json!({
                        "type": "salamander",
                        "salamander": { "password": pw },
                    }),
                );
            } else if obfs == "gecko" {
                root.insert(
                    "obfs".into(),
                    serde_json::json!({
                        "type": "gecko",
                        "gecko": { "password": pw },
                    }),
                );
            }
        }

        if self.has_port_hopping() {
            let secs = self.hop_secs.unwrap_or(DEFAULT_HOP_SECS);
            root.insert(
                "transport".into(),
                serde_json::json!({
                    "type": "udp",
                    "udp": { "hopInterval": format!("{secs}s") },
                }),
            );
        }

        if self.up_mbps.is_some() || self.down_mbps.is_some() {
            let mut bw = serde_json::Map::new();
            if let Some(u) = self.up_mbps {
                bw.insert("up".into(), serde_json::Value::String(format!("{u} mbps")));
            }
            if let Some(d) = self.down_mbps {
                bw.insert("down".into(), serde_json::Value::String(format!("{d} mbps")));
            }
            root.insert("bandwidth".into(), serde_json::Value::Object(bw));
        }

        serde_json::Value::Object(root).to_string()
    }
}
