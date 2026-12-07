use super::super::probe::{probe as probe_socks, Level, Probe};
use super::super::{parse_health_key, Kind, Server};
use super::logs::{parse_log_line, LogEvent};
use super::process::{
    free_loopback_port, nobody_ids, random_hex, resolve_verified_binary, spawn_hysteria,
    terminate_child, PrivateConfigDir,
};
use super::{resolve_host_ipv4, shared, HostResolver, HysteriaSpec};
use std::io::{BufRead, BufReader};
use std::process::Child;
use std::time::{Duration, Instant};

const PROBE_STARTUP_TIMEOUT: Duration = Duration::from_secs(10);

/// A saved check follows its exact configured slot, even while a settings
/// update is still in flight. It never starts a temporary test client.
pub fn probe_saved(key: &str, site: Option<&str>) -> Probe {
    let waiting = |text: &str| Probe { level: Level::Pending, text: text.into(), millis: 0 };
    let Some(key) = parse_health_key(key) else { return waiting("正在等代理配置生效"); };
    let server = {
        let st = shared().inner.lock().unwrap();
        let Some(routing) = &st.routing else { return waiting("正在等代理配置生效"); };
        let table = routing.table();
        let index = table.health_keys.iter().find_map(|(n, k)| (*k == key).then_some(*n));
        let Some(index) = index else { return waiting("正在等代理配置生效"); };
        if !st.path_ready { return waiting("正在等本地网络就绪"); }
        if st.specs.get(&index).is_none() || st.specs.get(&index) != table.hysteria.get(&index) {
            return waiting("正在等代理配置生效");
        }
        routing.resolve_server(index)
    };
    match server {
        Ok(server) => probe_socks(&server, site),
        Err(reason) if reason == "正在连接 Hysteria2 代理" => waiting(&reason),
        Err(text) => Probe { level: Level::Fail, text, millis: 0 },
    }
}

/// Probes a candidate Hysteria2 proxy: reuses an already-running managed client
/// if identical, otherwise starts a temporary unprivileged client, waits for
/// handshake/SOCKS5 readiness, and (when `site` is given) asks it to open `site:443`.
pub fn probe_hysteria(
    spec: &HysteriaSpec,
    site: Option<&str>,
    resolver: Option<&HostResolver>,
) -> Probe {
    let started = Instant::now();
    let done = |level: Level, text: String| Probe {
        level,
        text,
        millis: started.elapsed().as_millis() as u64,
    };

    if let Some(existing) = shared().running_socks_for(spec) {
        return probe_socks(&existing, site);
    }

    let bin = match resolve_verified_binary() {
        Ok(b) => b,
        Err(msg) => return done(Level::Fail, msg.to_string()),
    };
    let active_resolver = resolver.cloned().or_else(|| shared().active_resolver());
    let Some(resolved_ip) = resolve_host_ipv4(&spec.host, active_resolver.as_ref()) else {
        return done(Level::Fail, "服务器地址无法解析".into());
    };
    let Ok(port) = free_loopback_port() else {
        return done(Level::Fail, "无法分配本机端口".into());
    };
    let (Ok(user), Ok(pass)) = (random_hex(12), random_hex(16)) else {
        return done(Level::Fail, "无法生成临时凭据".into());
    };
    let cfg_json = spec.client_config_json(resolved_ip, port, &user, &pass);
    let as_nobody = nobody_ids();
    let cfg_dir = match PrivateConfigDir::create(&cfg_json, as_nobody) {
        Ok(d) => d,
        Err(_) => return done(Level::Fail, "无法准备 Hysteria2 临时配置".into()),
    };
    let mut child = match spawn_hysteria(&bin, &cfg_dir.config_file, as_nobody) {
        Ok(c) => c,
        Err(_) => return done(Level::Fail, "Hysteria2 客户端启动失败".into()),
    };
    struct ChildGuard(Option<Child>);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            if let Some(mut c) = self.0.take() {
                terminate_child(&mut c);
            }
        }
    }
    let stderr = child.stderr.take();
    let _guard = ChildGuard(Some(child));

    let (tx, rx) = std::sync::mpsc::channel::<Result<(), &'static str>>();
    if let Some(err_stream) = stderr {
        std::thread::Builder::new()
            .name("ac-hy2-probe".into())
            .spawn(move || {
                let mut last_err: Option<&'static str> = None;
                for line in BufReader::new(err_stream).lines().map_while(Result::ok) {
                    match parse_log_line(&line) {
                        LogEvent::Ready => {
                            let _ = tx.send(Ok(()));
                            return;
                        }
                        LogEvent::Failure(reason) => {
                            last_err = Some(reason);
                        }
                        LogEvent::Ignore => {}
                    }
                }
                let _ = tx.send(Err(last_err.unwrap_or("服务器没回应")));
            })
            .ok();
    }

    match rx.recv_timeout(PROBE_STARTUP_TIMEOUT) {
        Ok(Ok(())) => {
            cfg_dir.remove_file_only();
            let local = Server {
                kind: Kind::Socks5,
                host: "127.0.0.1".into(),
                port,
                auth: Some((user, pass)),
            };
            // The time of opening the site through the running client (what
            // every connection takes), not the client's own start, which
            // happens once: comparable with the other proxies (§70.7).
            probe_socks(&local, site)
        }
        Ok(Err(reason)) => done(Level::Fail, reason.to_string()),
        Err(_) => done(Level::Fail, "UDP 出不去".into()),
    }
}
