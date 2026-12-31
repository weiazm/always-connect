//! The panel network card's health (spec/panel-network-quality.md, DESIGN
//! §一百一十二, §一百二十七). While the panel is open, one round every 2 s: an
//! ICMP echo to the physical interface's router, a TCP handshake to the
//! VPN gateway bound to that interface, and TCP handshakes to the probe
//! hosts, sorted by the interface the kernel picked. The last five rounds
//! decide which segments are at fault, each by what it adds itself: one
//! that only carries the delay of the hop before it stays "ok".

mod probe;

use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::ffi::{c_char, CStr, CString};
use std::sync::{Mutex, OnceLock};

const WINDOW: usize = 5;
/// A reopened panel shows the last answer for this long (§69.8).
const FRESH_SECS: f64 = 60.0;
const LOCAL_SLOW_MEDIAN: f64 = 30.0;
const LOCAL_SPIKE: f64 = 200.0;
const LOCAL_SPIKES: usize = 2;
const LOCAL_DOWN_RUN: usize = 3;
const EXIT_EXTRA: f64 = 300.0;
const TUNNEL_EXTRA: f64 = 300.0;
/// The tunnel alone, when the exit cannot be measured.
const TUNNEL_ALONE: f64 = 800.0;
const DOWN_RUN: usize = 2;
const WEAK_SIGNAL: i32 = -67;

#[derive(Deserialize, Default, Clone)]
#[serde(default)]
pub struct Request {
    /// Measure a round first; false only re-reads the window.
    pub probe: bool,
    /// The physical interface ("en0"); its scoped default route names the
    /// router. The interface that routes the gateway (or the default
    /// route without a VPN) wins when it is an en* one.
    pub physical: Option<String>,
    /// The Wi-Fi interface's name; any other physical interface is wired.
    pub wifi: Option<String>,
    #[serde(skip)]
    pub wired: bool,
    /// Wi-Fi signal in dBm, when the system gives it.
    pub rssi: Option<i32>,
    /// The VPN gateway "a.b.c.d:port", while a VPN is connected.
    pub gateway: Option<String>,
    /// The connection carries the default route.
    pub vpn: bool,
    /// This App has paused the network: nothing gets out because of us.
    pub held: bool,
    pub hosts: Vec<String>,
    pub proxy: Option<ProxyIn>,
    /// The panel's DNS failure line, if any.
    pub dns: Option<String>,
}

/// The proxies' state as the panel already shows it (§69.22).
#[derive(Deserialize, Default, Clone)]
#[serde(default)]
pub struct ProxyIn {
    /// ok, warn, fail or pending.
    pub level: String,
    pub millis: Option<u32>,
    pub text: String,
}

/// One node of the card: its name, its value, the hover line.
#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Seg {
    /// Its own state: ok, slow or down; pending (no answer yet), unknown
    /// (cannot be measured) or unreached (the hop before it is down).
    pub level: &'static str,
    pub name: String,
    /// The value only: "4 ms", "不通", "测不到", "…".
    pub text: String,
    pub help: String,
}

/// The one thing the person can do about it, as a button.
#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Action {
    /// wifi, network or proxy: what the App opens.
    pub kind: &'static str,
    pub title: String,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Verdict {
    /// pending, ok, slow or down.
    pub level: &'static str,
    /// local, exit, tunnel or proxy: the first segment at fault.
    pub root: Option<&'static str>,
    /// Every segment at fault, by name.
    pub headline: String,
    /// Why, and what to do about it.
    pub advice: Option<String>,
    pub action: Option<Action>,
    /// A recent failure of one site that is not the network's: a quiet
    /// line, never the headline (DESIGN §112.7).
    pub note: Option<String>,
    pub local: Seg,
    /// Straight out through the router: 直连, and the way the other two take.
    pub exit: Seg,
    pub tunnel: Option<Seg>,
    pub proxy: Option<Seg>,
}

/// One segment's samples: Some(ms) answered, None lost.
type Samples = VecDeque<Option<f64>>;

#[derive(Default)]
struct Window {
    key: String,
    local: Samples,
    exit: Samples,
    tunnel: Samples,
    router_answered: bool,
    /// A round has been made: what is still empty was not measurable.
    measured: bool,
    at: f64,
}

/// What one round measured; None for a segment not measured this round.
#[derive(Default, Clone, Copy, Debug, PartialEq)]
pub struct Round {
    pub local: Option<Option<f64>>,
    pub exit: Option<Option<f64>>,
    pub tunnel: Option<Option<f64>>,
}

impl Window {
    fn clear(&mut self, key: String) {
        *self = Window { key, ..Window::default() };
    }

    fn push(&mut self, round: Round, now: f64) {
        for (samples, value) in [(&mut self.local, round.local), (&mut self.exit, round.exit), (&mut self.tunnel, round.tunnel)] {
            if let Some(value) = value {
                samples.push_back(value);
                while samples.len() > WINDOW { samples.pop_front(); }
            }
        }
        self.router_answered |= matches!(round.local, Some(Some(_)));
        self.measured = true;
        self.at = now;
    }
}

#[derive(Default, Debug)]
struct Stats {
    n: usize,
    median: Option<f64>,
    max: Option<f64>,
    lost: usize,
    trailing_lost: usize,
    spikes: usize,
}

fn stats(samples: &Samples) -> Stats {
    let mut answered: Vec<f64> = samples.iter().flatten().copied().collect();
    answered.sort_by(|a, b| a.total_cmp(b));
    let median = (!answered.is_empty()).then(|| {
        let mid = answered.len() / 2;
        if answered.len() % 2 == 1 { answered[mid] } else { (answered[mid - 1] + answered[mid]) / 2.0 }
    });
    Stats {
        n: samples.len(),
        median,
        max: answered.last().copied(),
        lost: samples.iter().filter(|s| s.is_none()).count(),
        trailing_lost: samples.iter().rev().take_while(|s| s.is_none()).count(),
        spikes: samples.iter().filter(|s| s.is_none_or(|ms| ms > LOCAL_SPIKE)).count(),
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Own {
    Pending,
    Unknown,
    /// Traffic flows through it, but it has no number of its own.
    Passing,
    Ok,
    Slow,
    Down,
    /// The hop before it is down.
    Unreached,
}

impl Own {
    fn bad(self) -> bool { matches!(self, Own::Slow | Own::Down) }
    fn works(self) -> bool { matches!(self, Own::Passing | Own::Ok | Own::Slow) }
    /// The panel's level; the same words for every segment.
    fn level(self) -> &'static str {
        match self {
            Own::Pending => "pending",
            Own::Unknown => "unknown",
            Own::Passing | Own::Ok => "ok",
            Own::Slow => "slow",
            Own::Down => "down",
            Own::Unreached => "unreached",
        }
    }
}

fn ms(value: f64) -> u32 { value.round().max(0.0) as u32 }

/// A space where Chinese meets a Latin word or number: "被 Wi-Fi 拖慢".
fn spaced(text: &str) -> String {
    let han = |c: char| ('\u{4E00}'..='\u{9FFF}').contains(&c);
    let latin = |c: char| c.is_ascii_alphanumeric();
    let mut out = String::with_capacity(text.len() + 8);
    let mut last: Option<char> = None;
    for c in text.chars() {
        if let Some(p) = last {
            if (han(p) && latin(c)) || (latin(p) && han(c)) { out.push(' '); }
        }
        out.push(c);
        last = Some(c);
    }
    out
}

impl Seg {
    fn spaced(mut self) -> Seg { self.text = spaced(&self.text); self.help = spaced(&self.help); self }
}

fn action(kind: &'static str, title: &str) -> Option<Action> { Some(Action { kind, title: title.to_owned() }) }

fn local_own(s: &Stats, answered_before: bool, measurable: bool) -> Own {
    if !measurable { return Own::Unknown; }
    if s.n == 0 { return Own::Pending; }
    if !answered_before { return if s.lost == s.n { Own::Unknown } else { Own::Pending }; }
    if s.trailing_lost >= LOCAL_DOWN_RUN { return Own::Down; }
    if s.median.is_some_and(|m| m > LOCAL_SLOW_MEDIAN) || s.spikes >= LOCAL_SPIKES { return Own::Slow; }
    if s.median.is_none() { return Own::Pending; }
    Own::Ok
}

fn exit_own(s: &Stats, local: Option<f64>, measurable: bool) -> Own {
    if !measurable { return Own::Unknown; }
    if s.trailing_lost >= DOWN_RUN { return Own::Down; }
    let Some(median) = s.median else { return Own::Pending };
    if median - local.unwrap_or(0.0) > EXIT_EXTRA { Own::Slow } else { Own::Ok }
}

fn tunnel_own(s: &Stats, base: Option<f64>) -> Own {
    if s.trailing_lost >= DOWN_RUN { return Own::Down; }
    let Some(median) = s.median else { return Own::Pending };
    let slow = match base { Some(base) => median - base > TUNNEL_EXTRA, None => median > TUNNEL_ALONE };
    if slow { Own::Slow } else { Own::Ok }
}

fn proxy_own(p: &ProxyIn) -> Own {
    match p.level.as_str() {
        "ok" => Own::Ok,
        "warn" => Own::Slow,
        "fail" => Own::Down,
        _ => Own::Pending,
    }
}

/// Round-trip text and the hover line's numbers.
fn numbers(s: &Stats) -> String {
    let mut parts = Vec::new();
    if let Some(median) = s.median { parts.push(format!("中位数 {} ms", ms(median))); }
    if let Some(max) = s.max { parts.push(format!("最慢 {} ms", ms(max))); }
    if s.lost > 0 { parts.push(format!("{} 次里 {} 次没回应", s.n, s.lost)); }
    if parts.is_empty() { "还没有结果".into() } else { parts.join("，") }
}

fn seg_text(own: Own, s: &Stats) -> String {
    match own {
        Own::Pending => "…".into(),
        Own::Unknown => "测不到".into(),
        Own::Passing => "通".into(),
        Own::Down => "不通".into(),
        Own::Unreached => "到不了".into(),
        _ => s.median.map(|m| format!("{} ms", ms(m))).unwrap_or_else(|| "…".into()),
    }
}

/// Quick round trips behind the router: it forwards traffic at once, only
/// its own answers to pings are slow (many routers put those last).
fn quick(s: &Stats) -> bool {
    s.n >= 2 && s.lost == 0 && s.max.is_some_and(|m| m <= LOCAL_SLOW_MEDIAN)
}

/// "Wi-Fi、外网和 Cisco".
fn listed(names: &[&str]) -> String {
    match names {
        [] => String::new(),
        [one] => (*one).to_string(),
        [first @ .., last] => format!("{}和{last}", first.join("、")),
    }
}

/// The card's verdict from the window and the panel's own knowledge.
fn evaluate(w: &Window, req: &Request, router_found: bool) -> Verdict {
    let kind = if req.wired { "有线" } else if req.physical.is_some() { "Wi-Fi" } else { "本机网络" };
    let local_word = if req.wired || req.physical.is_none() { "本机网络" } else { "Wi-Fi" };
    let (ls, es, ts) = (stats(&w.local), stats(&w.exit), stats(&w.tunnel));
    let exit_measurable = if req.vpn { req.gateway.is_some() } else { true };
    // After a round, a segment none of the probes went through has no answer
    // to wait for.
    let settled = |own: Own, s: &Stats| if own == Own::Pending && w.measured && s.n == 0 { Own::Unknown } else { own };
    let mut local = local_own(&ls, w.router_answered, router_found);
    let ping_only = local == Own::Slow && (quick(&es) || quick(&ts));
    if ping_only { local = Own::Passing; }
    // A link that is only now and then slow: any later answer may have met
    // one of its bad moments, so the later segments are held to those.
    let erratic = ls.max.filter(|_| local == Own::Slow && ls.median.is_some_and(|m| m <= LOCAL_SLOW_MEDIAN));
    let exit_base = erratic.or(ls.median.filter(|_| matches!(local, Own::Ok | Own::Slow)));
    let mut exit = settled(exit_own(&es, exit_base, exit_measurable), &es);
    let tunnel_base = es.median.filter(|_| matches!(exit, Own::Ok | Own::Slow)).map(|m| m.max(erratic.unwrap_or(0.0)));
    let mut tunnel = req.vpn.then(|| settled(tunnel_own(&ts, tunnel_base), &ts));
    // The proxy interface itself is not passing traffic (the same line
    // carries it): every proxied site is down, whatever the server says.
    let redirect_broken = req.proxy.is_some()
        && req.dns.as_deref().is_some_and(|d| d.contains(crate::proxy_only::REDIRECT_FAILED_LEAD));
    let mut proxy = req.proxy.as_ref().map(|p| if redirect_broken { Own::Down } else { proxy_own(p) });
    // Traffic that flows proves the hop under it: a router that never
    // answers pings, or a gateway that refuses a side connection (Cisco's
    // own filter), works while the tunnel does.
    let tunnel_ok = tunnel.is_some_and(Own::works);
    if tunnel_ok && matches!(exit, Own::Down | Own::Unknown) { exit = Own::Passing; }
    if proxy == Some(Own::Ok) && exit == Own::Unknown { exit = Own::Passing; }
    let carried = exit.works() || tunnel_ok || proxy == Some(Own::Ok);
    if carried && matches!(local, Own::Down | Own::Unknown) { local = Own::Passing; }
    // Behind a dead hop nothing can be said about a segment, good or bad.
    let behind = |own: Own| if own.works() { own } else { Own::Unreached };
    if local == Own::Down { exit = behind(exit); }
    if local == Own::Down || exit == Own::Down {
        tunnel = tunnel.map(behind);
        proxy = proxy.map(behind);
    }

    let signal = req.rssi.filter(|_| !req.wired).map(|r| format!("；Wi-Fi 信号 {r} dBm")).unwrap_or_default();
    let local_help = if !router_found {
        "本机到路由器：没找到路由器".to_string()
    } else if ping_only {
        format!("本机到路由器：路由器回应 ping 慢（{}），但网站很快，说明这一段不慢{signal}", numbers(&ls))
    } else if local == Own::Passing {
        format!("本机到路由器：路由器不回应 ping，没有数字；网站打得开，说明这一段是通的{signal}")
    } else if local == Own::Unknown {
        format!("本机到路由器：路由器不回应 ping，测不到{signal}")
    } else {
        format!("本机到路由器的往返（最近 10 秒）：{}{signal}", numbers(&ls))
    };
    // A healthy segment behind a slow one: a big number that is not its own.
    let slowed_by = if local == Own::Slow { Some(local_word) } else if exit == Own::Slow { Some("外网") } else { None };
    let dragged = |own: Option<Own>, by: Option<&str>| match (own, by) {
        (Some(Own::Ok), Some(by)) => format!("（被{by}拖慢，不算它的问题）"),
        _ => String::new(),
    };
    let exit_what = if req.vpn { "不走 Cisco 出去的往返（到 VPN 网关）" } else { "直连网站的往返" };
    let exit_help = match exit {
        Own::Passing => format!("{exit_what}：没有数字；别的流量出得去，说明外网是通的"),
        Own::Unknown if req.vpn && req.gateway.is_none() => format!("{exit_what}：不知道网关地址，测不到"),
        Own::Unknown => format!("{exit_what}：测不到"),
        _ => format!("{exit_what}（最近 10 秒）：{}{}", numbers(&es), dragged(Some(exit), slowed_by.filter(|_| local == Own::Slow))),
    };
    let tunnel_seg = tunnel.map(|own| Seg {
        level: own.level(),
        name: "Cisco".into(),
        text: seg_text(own, &ts),
        help: if own == Own::Unknown {
            "经隧道到网站的往返：探测的网站都没走 Cisco，测不到".to_string()
        } else {
            format!("经隧道到网站的往返（最近 10 秒）：{}{}", numbers(&ts), dragged(tunnel, slowed_by))
        },
    });
    let proxy_seg = req.proxy.as_ref().zip(proxy).map(|(p, own)| Seg {
        level: own.level(),
        name: "代理".into(),
        text: match own {
            Own::Ok => p.millis.map(|m| format!("{m} ms")).unwrap_or_else(|| "正常".into()),
            Own::Slow => "部分打不开".into(),
            Own::Down => "连不上".into(),
            Own::Unreached => "到不了".into(),
            _ => "…".into(),
        },
        help: format!("{}{}", if p.text.is_empty() { "经代理打开网站的耗时".to_string() } else { p.text.clone() },
                      dragged(proxy, slowed_by)),
    });

    // Wi-Fi users can switch networks; a wired Mac has its own settings.
    let network_action = |title: &str| if req.wired || req.physical.is_none() { action("network", "打开网络设置") } else { action("wifi", title) };
    let tunnel_extra = ms(ts.median.unwrap_or(0.0) - es.median.filter(|_| matches!(exit, Own::Ok | Own::Slow)).unwrap_or(0.0));
    // Each segment at fault, nearest first: its name when it is merely slow
    // (None: its own words), the words alone, why and what to do when it is
    // the only one or the first, the same as a further one, the button.
    struct Fault { id: &'static str, down: bool, slow_name: Option<&'static str>, words: String, first: String, also: String, act: Option<Action> }
    let mut faults: Vec<Fault> = Vec::new();
    if local == Own::Down {
        let check = if req.wired { "检查网线是否插好。" } else { "检查 Wi-Fi 是否连着。" };
        faults.push(Fault { id: "local", down: true, slow_name: None, words: "本机网络不通".into(),
            first: format!("路由器没有回应，{check}"), also: String::new(), act: network_action("打开 Wi-Fi 设置") });
    } else if local == Own::Slow {
        let lead = match ls.median {
            Some(m) if m > LOCAL_SLOW_MEDIAN => format!("到路由器要 {} ms，正常在 10 ms 内。", ms(m)),
            // The usual answer is quick: single ones made the link slow.
            _ => format!("到路由器时快时慢：最近 {} 次里有 {} 次超过 {LOCAL_SPIKE} ms 或没回应。", ls.n, ls.spikes),
        };
        let fix = match req.rssi {
            _ if req.wired => "检查网线和交换机。".to_string(),
            Some(r) if r < WEAK_SIGNAL => format!("Wi-Fi 信号弱（{r} dBm），靠近路由器或插网线会好。"),
            Some(_) => "信号不差，多半是这里人多；插网线或换个 Wi-Fi 会好。".to_string(),
            None => "插网线或换个 Wi-Fi 会好。".to_string(),
        };
        faults.push(Fault { id: "local", down: false, slow_name: Some(local_word), words: format!("{local_word}慢"),
            first: lead + &fix, also: String::new(), act: network_action("打开 Wi-Fi 设置") });
    }
    if exit.bad() {
        let lead = if matches!(local, Own::Ok | Own::Passing) { format!("{local_word}正常，") } else { String::new() };
        let blame = if req.vpn { "，不是 VPN 的问题" } else { "" };
        let extra = ms(es.median.unwrap_or(0.0) - ls.median.filter(|_| local == Own::Slow).unwrap_or(0.0));
        let down = exit == Own::Down;
        // The proxy gets out the same way: only the direct sites are cut off.
        let direct_only = down && !req.vpn && proxy == Some(Own::Ok);
        faults.push(Fault { id: "exit", down, slow_name: (!down).then_some("外网"),
            words: if direct_only { "直连不通" } else if down { "外网不通" } else { "外网慢" }.into(),
            first: if direct_only {
                format!("{lead}走代理的网站也打得开，只有直连的网站连不上。换个网络（比如手机热点）试试。")
            } else if down {
                format!("{lead}但出不去外网{blame}。换个网络（比如手机热点）试试；只有这里不通的话，找网络管理员。")
            } else {
                format!("{lead}出了路由器要 {extra} ms{blame}。换个网络（比如手机热点）会好。")
            },
            also: if down { "出了路由器也不通。".into() } else { format!("出了路由器还多花 {extra} ms。") },
            act: network_action("换个网络") });
    }
    if let Some(own) = tunnel.filter(|t| t.bad()) {
        let down = own == Own::Down;
        let side = if proxy.is_none_or(Own::bad) { "直连不受影响" } else { "直连和代理不受影响" };
        faults.push(Fault { id: "tunnel", down, slow_name: (!down).then_some("Cisco"),
            words: if down { "Cisco 隧道不通" } else { "Cisco 慢" }.into(),
            first: if down {
                format!("隧道里连不上网站，{side}。可以断开再连一次 Cisco。")
            } else {
                format!("{} {tunnel_extra} ms，可能是 VPN 服务器忙，{side}。一直这样可以断开重连。",
                        if matches!(exit, Own::Ok | Own::Slow) { "隧道比直连多花" } else { "经隧道要" })
            },
            also: if down { "Cisco 隧道里也连不上网站，可以断开再连一次。".into() }
                  else { format!("Cisco 自己还多花 {tunnel_extra} ms，之后还慢就断开重连。") },
            act: None });
    }
    if let (Some(own), Some(p)) = (proxy.filter(|p| p.bad()), req.proxy.as_ref()) {
        let (words, first, also) = if redirect_broken {
            ("代理没接通", "代理网卡没接通，走代理的网站暂时打不开（不会改走直连），App 正在自动重建。一直这样可以关掉再打开分流代理。".to_string(),
             "代理网卡也没接通，App 正在自动重建。")
        } else if own == Own::Down {
            ("代理连不上", "代理服务器没有回应，只影响走代理的网站。".to_string(), "代理服务器也没有回应。")
        } else {
            let reason = if p.text.is_empty() { "经代理有网站打不开".to_string() } else { p.text.trim_end_matches('。').to_string() };
            ("代理有网站打不开", format!("{reason}。只影响走代理的网站。"), "经代理也有网站打不开。")
        };
        faults.push(Fault { id: "proxy", down: own == Own::Down, slow_name: None, words: words.into(),
            first, also: also.into(), act: action("proxy", "代理设置") });
    }

    let slow_names: Option<Vec<&str>> = faults.iter().map(|f| f.slow_name).collect();
    let headline = match (faults.as_slice(), slow_names) {
        ([], _) if w.measured && [Some(local), Some(exit), tunnel, proxy].iter().flatten().any(|o| o.works()) => "网络良好".to_string(),
        ([], _) => "检测中…".to_string(),
        ([one], _) => one.words.clone(),
        (_, Some(names)) => format!("{}都慢", listed(&names)),
        (all, None) => all.iter().map(|f| f.words.as_str()).collect::<Vec<_>>().join("，"),
    };
    let level = if faults.iter().any(|f| f.down) { "down" }
        else if !faults.is_empty() { "slow" }
        else if headline == "网络良好" { "ok" }
        else { "pending" };
    let advice = faults.split_first().map(|(first, rest)| {
        // Several: the numbers are on the card, so what to do comes at once.
        let lead = if local == Own::Slow && !rest.is_empty() {
            if req.wired { "先检查网线和交换机。" } else { "先换个 Wi-Fi 或插网线。" }.to_string()
        } else {
            first.first.clone()
        };
        rest.iter().fold(lead, |text, fault| text + &fault.also)
    });
    // The panel's failure line (DNS or one site through the proxy): its
    // own quiet line, worded for now.
    let note = req.dns.as_deref().map(str::trim).filter(|d| !d.is_empty() && !redirect_broken)
        .map(|d| note_with_fix(d.trim_start_matches("最近一分钟，")));
    Verdict {
        level,
        root: faults.first().map(|f| f.id),
        headline: spaced(&headline),
        advice: advice.map(|a| spaced(&a)),
        action: faults.iter().find_map(|f| f.act.clone()),
        note: note.map(|n| spaced(&n)),
        local: Seg { level: local.level(), name: kind.into(), text: seg_text(local, &ls), help: local_help }.spaced(),
        exit: Seg { level: exit.level(), name: "直连".into(), text: seg_text(exit, &es), help: exit_help }.spaced(),
        tunnel: tunnel_seg.map(Seg::spaced),
        proxy: proxy_seg.map(Seg::spaced),
    }
}

/// One site's recent failure, with what to do when the reason says it.
fn note_with_fix(failure: &str) -> String {
    let fix = if ["代理 DNS 未返回有效应答", "自定义 DNS 未返回有效应答"].iter().any(|of_proxy| failure.contains(of_proxy)) {
        "；一直这样可以到 设置 → 分流代理 给这个代理换个 DNS"
    } else if failure.contains("拒绝了用户名或密码") {
        "；到 设置 → 分流代理 检查这个代理的用户名和密码"
    } else if failure.contains("VPN DNS 尚未就绪") {
        "；VPN 刚连上时会有一下，稍后再开就好"
    } else {
        ""
    };
    format!("刚才{failure}{fix}")
}

fn window() -> std::sync::MutexGuard<'static, Window> {
    static WINDOW_STATE: OnceLock<Mutex<Window>> = OnceLock::new();
    WINDOW_STATE.get_or_init(Default::default).lock().unwrap_or_else(|e| e.into_inner())
}

fn base_key(req: &Request) -> String {
    format!("{}|{}|{}", req.vpn, req.gateway.as_deref().unwrap_or(""), req.physical.as_deref().unwrap_or(""))
}

/// The request with the physical interface the routes actually use.
fn resolve(req: &Request) -> (Request, Option<std::net::Ipv4Addr>) {
    let mut req = req.clone();
    let routed = if req.vpn {
        req.gateway.as_deref().and_then(|g| g.rsplit_once(':')).and_then(|(ip, _)| crate::connections::route_interface(ip))
    } else {
        crate::connections::default_route_interface()
    };
    if let Some(name) = routed.filter(|n| crate::physical_path::is_physical(n)) { req.physical = Some(name); }
    req.wired = req.physical.is_some() && req.physical != req.wifi;
    if req.wired { req.rssi = None; }
    let router = req.physical.as_deref().and_then(probe::router_of);
    (req, router)
}

/// One call from the panel: measure (when asked) and judge.
pub fn run(req: &Request, now: f64) -> Verdict {
    let (req, router) = resolve(req);
    let key = format!("{}|{}", base_key(&req), router.map(|r| r.to_string()).unwrap_or_default());
    {
        let mut w = window();
        if w.key != key || (w.at > 0.0 && now - w.at > FRESH_SECS) { w.clear(key.clone()); }
    }
    if req.probe && !req.held {
        // Measured without the lock: a round takes up to ~2.5 s.
        let round = probe::round(&req, router);
        let mut w = window();
        if w.key == key { w.push(round, now); }
    }
    if req.held { return paused(evaluate(&Window::default(), &req, router.is_some())); }
    let w = window();
    evaluate(&w, &req, router.is_some())
}

/// While drop protection keeps the network closed every probe fails, and the
/// card used to tell people to check the cable (DESIGN §134.5).
fn paused(mut v: Verdict) -> Verdict {
    let stopped = |seg: &mut Seg| {
        seg.level = "unreached";
        seg.text = "暂停".into();
        seg.help = "断线保护暂停了上网，没有检测这一段".into();
    };
    stopped(&mut v.local);
    stopped(&mut v.exit);
    v.tunnel.as_mut().map(stopped);
    v.proxy.as_mut().map(stopped);
    Verdict {
        level: "down", root: None, headline: "上网已暂停".into(),
        advice: Some("是断线保护暂停的，不是网线或 Wi-Fi 的问题。连上 Cisco 或断开它就恢复。".into()),
        action: None, note: None, ..v
    }
}

/// The 体检 row (one click, §92): three rounds of its own, the panel's
/// window untouched.
pub fn checkup(req: &Request) -> serde_json::Value {
    let (req, router) = resolve(req);
    let mut w = Window::default();
    for i in 0..3 {
        if i > 0 { std::thread::sleep(std::time::Duration::from_millis(400)); }
        w.push(probe::round(&req, router), f64::from(i));
    }
    checkup_row(&evaluate(&w, &req, router.is_some()))
}

fn checkup_row(v: &Verdict) -> serde_json::Value {
    let parts: Vec<String> = [Some(&v.local), Some(&v.exit), v.tunnel.as_ref(), v.proxy.as_ref()].into_iter().flatten()
        .map(|seg| format!("{} {}", seg.name, seg.text)).collect();
    let mut detail = format!("{}：{}", v.headline, parts.join(" · "));
    if let Some(advice) = &v.advice { detail.push_str("。"); detail.push_str(advice); }
    serde_json::json!({
        "passed": v.level == "ok",
        "warning": v.level == "slow",
        "informational": v.level == "pending",
        "detail": detail,
    })
}

#[no_mangle]
pub unsafe extern "C" fn ac_net_quality(request: *const c_char) -> *mut c_char {
    let text = if request.is_null() { "{}" } else { CStr::from_ptr(request).to_str().unwrap_or("{}") };
    let req: Request = serde_json::from_str(text).unwrap_or_default();
    let verdict = run(&req, crate::proxy_health::ac_proxy_health_now());
    let json = serde_json::to_string(&verdict).unwrap_or_else(|_| "{}".into());
    CString::new(json).map(CString::into_raw).unwrap_or(std::ptr::null_mut())
}

/// Blocks about 6 s: never on the main thread.
#[no_mangle]
pub unsafe extern "C" fn ac_net_quality_checkup(request: *const c_char) -> *mut c_char {
    let text = if request.is_null() { "{}" } else { CStr::from_ptr(request).to_str().unwrap_or("{}") };
    let req: Request = serde_json::from_str(text).unwrap_or_default();
    let json = serde_json::to_string(&checkup(&req)).unwrap_or_else(|_| "{}".into());
    CString::new(json).map(CString::into_raw).unwrap_or(std::ptr::null_mut())
}

/// The connection changed: earlier rounds measured another path.
#[no_mangle]
pub extern "C" fn ac_net_quality_reset() {
    window().clear(String::new());
}

#[cfg(test)]
mod tests;
