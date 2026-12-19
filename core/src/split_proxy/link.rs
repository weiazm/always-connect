//! Proxy links accepted by the proxy editor and configuration import.
//! Covers native Rust upstreams (SOCKS5, HTTP) and all seven managed sing-box
//! protocols (Trojan, Hysteria2, VLESS-Reality, AnyTLS, SS2022, TUIC, VMess-WS).

use serde::Serialize;
use unicode_segmentation::UnicodeSegmentation;

#[derive(Default, Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Kind {
    #[default]
    Socks5,
    Http,
    Hysteria2,
    Trojan,
    Vless,
    Anytls,
    Ss2022,
    Tuic,
    Vmess,
}

#[cfg(test)]
impl Kind {
    pub(crate) fn as_str(&self) -> &'static str {
        match self {
            Kind::Socks5 => "socks5",
            Kind::Http => "http",
            Kind::Hysteria2 => "hysteria2",
            Kind::Trojan => "trojan",
            Kind::Vless => "vless",
            Kind::Anytls => "anytls",
            Kind::Ss2022 => "ss2022",
            Kind::Tuic => "tuic",
            Kind::Vmess => "vmess",
        }
    }
}

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Link {
    pub(crate) kind: Kind,
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) username: Option<String>,
    pub(crate) password: Option<String>,
    pub(crate) name: Option<String>,
    pub(crate) assumed_kind: bool,
    pub(crate) ports: Option<String>,
    pub(crate) sni: Option<String>,
    #[serde(rename = "pinSHA256")]
    pub(crate) pin_sha256: Option<String>,
    pub(crate) obfs: Option<String>,
    pub(crate) obfs_password: Option<String>,
    pub(crate) ech: Option<String>,
    pub(crate) up_mbps: Option<u32>,
    pub(crate) down_mbps: Option<u32>,
    pub(crate) hop_seconds: Option<u32>,
    // New managed protocol fields (spec/sing-box-proxy.md §1, §4)
    pub(crate) uuid: Option<String>,
    pub(crate) public_key: Option<String>,
    #[serde(rename = "shortID")]
    pub(crate) short_id: Option<String>,
    pub(crate) fingerprint: Option<String>,
    pub(crate) flow: Option<String>,
    pub(crate) method: Option<String>,
    pub(crate) alpn: Option<Vec<String>>,
    pub(crate) congestion_control: Option<String>,
    pub(crate) udp_relay_mode: Option<String>,
    pub(crate) security: Option<String>,
    pub(crate) ws_host: Option<String>,
    pub(crate) ws_path: Option<String>,
    pub(crate) tls: Option<bool>,
    pub(crate) hysteria_summary: Option<String>,
}

pub(crate) fn parse(input: &str) -> Result<Link, String> {
    // Foundation's whitespace set also contains ZERO WIDTH SPACE.
    let text = input.trim_matches(|ch: char| ch.is_whitespace() || ch == '\u{200b}');
    if text.is_empty() {
        return Err("填一个代理地址，例如 socks5://、http://、hy2://、trojan://、vless://、anytls://、ss://、tuic:// 或 vmess://".into());
    }
    let scheme = scheme_index(text);
    if let Some(index) = scheme {
        let scheme = &text[..index];
        match scheme.to_lowercase().as_str() {
            "hy2"
            | "hysteria2"
            | "hy2+realm"
            | "hysteria2+realm"
            | "hy2+realm+http"
            | "hysteria2+realm+http" => {
                let uri = super::uri::hysteria2::parse_uri(text)?;
                return Ok(Link {
                    kind: Kind::Hysteria2,
                    host: uri.host,
                    port: uri.first_port,
                    password: uri.auth,
                    name: uri.name,
                    ports: Some(uri.ports),
                    sni: uri.sni,
                    pin_sha256: uri.pin_sha256,
                    obfs: uri.obfs,
                    obfs_password: uri.obfs_password,
                    ech: uri.ech,
                    up_mbps: uri.up_mbps,
                    down_mbps: uri.down_mbps,
                    hop_seconds: uri.hop_secs,
                    hysteria_summary: Some(uri.summary),
                    ..Link::default()
                });
            }
            "trojan" => {
                let uri = super::uri::trojan::parse_uri(text)?;
                return Ok(Link {
                    kind: Kind::Trojan,
                    host: uri.host,
                    port: uri.port,
                    password: uri.password,
                    name: uri.name,
                    sni: uri.sni,
                    pin_sha256: uri.pin_sha256,
                    hysteria_summary: Some(uri.summary),
                    ..Link::default()
                });
            }
            "vless" => {
                let uri = super::uri::vless::parse_uri(text)?;
                return Ok(Link {
                    kind: Kind::Vless,
                    host: uri.host,
                    port: uri.port,
                    uuid: uri.uuid,
                    name: uri.name,
                    sni: Some(uri.sni),
                    public_key: Some(uri.public_key),
                    short_id: uri.short_id,
                    fingerprint: Some(uri.fingerprint),
                    flow: uri.flow,
                    hysteria_summary: Some(uri.summary),
                    ..Link::default()
                });
            }
            "anytls" => {
                let uri = super::uri::anytls::parse_uri(text)?;
                return Ok(Link {
                    kind: Kind::Anytls,
                    host: uri.host,
                    port: uri.port,
                    password: uri.password,
                    name: uri.name,
                    sni: uri.sni,
                    pin_sha256: uri.pin_sha256,
                    hysteria_summary: Some(uri.summary),
                    ..Link::default()
                });
            }
            "ss" => {
                let uri = super::uri::ss2022::parse_uri(text)?;
                return Ok(Link {
                    kind: Kind::Ss2022,
                    host: uri.host,
                    port: uri.port,
                    method: Some(uri.method),
                    password: uri.password,
                    name: uri.name,
                    hysteria_summary: Some(uri.summary),
                    ..Link::default()
                });
            }
            "tuic" => {
                let uri = super::uri::tuic::parse_uri(text)?;
                return Ok(Link {
                    kind: Kind::Tuic,
                    host: uri.host,
                    port: uri.port,
                    uuid: uri.uuid,
                    password: uri.password,
                    name: uri.name,
                    sni: uri.sni,
                    pin_sha256: uri.pin_sha256,
                    alpn: (!uri.alpn.is_empty()).then_some(uri.alpn),
                    congestion_control: uri.congestion_control,
                    udp_relay_mode: uri.udp_relay_mode,
                    hysteria_summary: Some(uri.summary),
                    ..Link::default()
                });
            }
            "vmess" => {
                let uri = super::uri::vmess::parse_uri(text)?;
                return Ok(Link {
                    kind: Kind::Vmess,
                    host: uri.host,
                    port: uri.port,
                    uuid: uri.uuid,
                    security: Some(uri.security),
                    ws_host: uri.ws_host,
                    ws_path: uri.ws_path,
                    tls: Some(uri.tls),
                    sni: uri.sni,
                    pin_sha256: uri.pin_sha256,
                    name: uri.name,
                    hysteria_summary: Some(uri.summary),
                    ..Link::default()
                });
            }
            _ => {}
        }
    }
    if delimiters(text, ",").next().is_some() {
        parse_list(text)
    } else {
        parse_address(text, scheme)
    }
}

fn delimiters<'a>(text: &'a str, choices: &'a str) -> impl DoubleEndedIterator<Item = usize> + 'a {
    text.grapheme_indices(true)
        .filter_map(move |(index, grapheme)| choices.contains(grapheme).then_some(index))
}

fn scheme_index(text: &str) -> Option<usize> {
    delimiters(text, ":").find(|&index| text[index..].graphemes(true).take(3).eq([":", "/", "/"]))
}

fn parse_address(text: &str, scheme: Option<usize>) -> Result<Link, String> {
    let (kind, assumed_kind, text) = match scheme {
        Some(index) => {
            let (scheme, rest) = text.split_at(index);
            let kind = match scheme.to_lowercase().as_str() {
                "socks5" | "socks5h" | "socks" => Kind::Socks5,
                "http" => Kind::Http,
                "https" => {
                    return Err("暂不支持 HTTPS（加密）代理，请用 http:// 或 socks5://".into())
                }
                "socks4" | "socks4a" => return Err("不支持 SOCKS4，请用 SOCKS5".into()),
                _ => {
                    return Err(
                        "认不出代理类型，支持 socks5://、http://、hysteria2://（hy2://）、trojan://、vless://、anytls://、ss://、tuic://、vmess://".into(),
                    )
                }
            };
            (kind, false, &rest[3..])
        }
        None => (Kind::Socks5, true, text),
    };
    let (address, name) = match delimiters(text, "#").next() {
        Some(index) => (&text[..index], decode_field(&text[index + 1..])),
        None => (text, None),
    };
    let address = &address[..delimiters(address, "/?").next().unwrap_or(address.len())];
    let (address, username, password) = match delimiters(address, "@").next_back() {
        Some(index) => {
            let login = &address[..index];
            let (username, password) = delimiters(login, ":")
                .next()
                .map_or((login, ""), |index| (&login[..index], &login[index + 1..]));
            let username = decode_field(username).ok_or("@ 前面的用户名是空的")?;
            (
                &address[index + 1..],
                Some(username),
                decode_field(password),
            )
        }
        None => (address, None, None),
    };
    let (host, port) = if address.graphemes(true).next() == Some("[") {
        let close = delimiters(address, "]").next().ok_or("IPv6 地址少了 ]")?;
        let rest = &address[close + 1..];
        if rest.graphemes(true).next() != Some(":") {
            return Err("缺端口，例如 [::1]:1080".into());
        }
        (&address[1..close], &rest[1..])
    } else {
        let colon = delimiters(address, ":")
            .next_back()
            .ok_or("缺端口，例如 1.2.3.4:1080")?;
        (&address[..colon], &address[colon + 1..])
    };
    build(kind, assumed_kind, host, port, username, password, name)
}

/// `[name =] socks5|http, host, port[, user, pass][, key=value…]`.
fn parse_list(text: &str) -> Result<Link, String> {
    let (name, text) = match delimiters(text, "=,").next() {
        Some(index) if text.as_bytes()[index] == b'=' => (
            Some(trim_horizontal(&text[..index]).into()),
            &text[index + 1..],
        ),
        _ => (None, text),
    };
    let mut start = 0;
    let fields = delimiters(text, ",")
        .chain(std::iter::once(text.len()))
        .map(|end| {
            let field = &text[start..end];
            start = end + 1;
            field
        })
        .filter(|field| !field.is_empty())
        .map(trim_horizontal)
        .filter(|field| delimiters(field, "=").next().is_none())
        .collect::<Vec<_>>();
    let [kind, host, port, credentials @ ..] = fields.as_slice() else {
        return Err("逗号写法要有 类型, 地址, 端口".into());
    };
    let kind = match kind.to_lowercase().as_str() {
        "socks5" | "socks5h" | "socks" => Kind::Socks5,
        "http" => Kind::Http,
        "https" | "socks5-tls" => return Err("暂不支持加密的代理，请用 http 或 socks5".into()),
        _ => return Err(format!("认不出代理类型 {}，支持 socks5 和 http", fields[0])),
    };
    let credential = |index: usize| {
        credentials
            .get(index)
            .filter(|value| !value.is_empty())
            .map(|value| (*value).to_owned())
    };
    build(
        kind,
        false,
        host.trim_matches(['[', ']']),
        port,
        credential(0),
        credential(1),
        name,
    )
}

fn trim_horizontal(text: &str) -> &str {
    text.trim_matches(|ch: char| {
        (ch.is_whitespace() && !matches!(ch, '\n'..='\r' | '\u{85}' | '\u{2028}' | '\u{2029}'))
            || ch == '\u{200b}'
    })
}

fn decode_field(text: &str) -> Option<String> {
    if text.is_empty() {
        return None;
    }
    if !text.split('%').skip(1).all(|suffix| {
        suffix
            .as_bytes()
            .get(..2)
            .is_some_and(|digits| digits.iter().all(u8::is_ascii_hexdigit))
    }) {
        return None;
    }
    super::percent_decode(text)
}

fn build(
    kind: Kind,
    assumed_kind: bool,
    host: &str,
    port: &str,
    username: Option<String>,
    password: Option<String>,
    name: Option<String>,
) -> Result<Link, String> {
    if host.is_empty()
        || host.len() > 253
        || !host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".-_:".contains(&byte))
    {
        return Err("地址只能是 IP 或域名，例如 1.2.3.4 或 proxy.example.com".into());
    }
    let port = port
        .parse::<u16>()
        .ok()
        .filter(|port| *port > 0)
        .ok_or("端口是 1–65535 之间的数字")?;
    if [username.as_ref(), password.as_ref()]
        .into_iter()
        .flatten()
        .any(|text| text.len() > 255)
    {
        return Err("用户名和密码各最多 255 字节".into());
    }
    Ok(Link {
        kind,
        host: host.into(),
        port,
        username,
        password,
        name,
        assumed_kind,
        ..Link::default()
    })
}
