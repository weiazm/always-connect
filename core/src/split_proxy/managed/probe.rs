//! On-demand probing of saved or candidate managed proxies (spec/sing-box-proxy.md §3).

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use crate::rule_dns::Config as DnsConfig;
use crate::split_proxy::{Kind, Level, Probe, Server};

use super::config::{build_engine_config, BuiltEntrance, ManagedSpec};
use super::process::{
    drain_stderr, free_loopback_ports, nobody_ids, random_hex, resolve_verified_binary,
    spawn_engine, verify_entrances_ready, GenerationLease,
};
use super::{resolve_host_ipv4, shared, HostResolver};

/// Probes a saved managed proxy by its health key, reusing the already-running
/// shared engine entrance (or starting it on demand if parked in Standby; no
/// second child process is ever started).
pub fn probe_saved(key: &str, site: Option<&str>, dns: Option<&DnsConfig>) -> Probe {
    let key = key.trim();
    match shared().acquire_entrances_for_probe(key, Duration::from_secs(5)) {
        Ok((local, tunnel, prefer_tunnel, _guard)) => {
            let primary = if prefer_tunnel {
                tunnel.as_ref().unwrap_or(&local)
            } else {
                &local
            };
            let mut result = probe_through_entrance(primary, site, dns);
            if result.level != Level::Ok {
                if let Some(alt) = tunnel.as_ref().filter(|_| !prefer_tunnel) {
                    if is_transport_failure(&result.text) {
                        let retry = probe_through_entrance(alt, site, dns);
                        if retry.level == Level::Ok {
                            result = retry;
                        }
                    }
                }
            }
            result
        }
        Err(Some(reason)) => Probe { level: Level::Fail, text: reason, millis: None },
        Err(None) => Probe { level: Level::Pending, text: "等待连接…".into(), millis: None },
    }
}

/// Probes a candidate (unsaved) managed proxy inside a short-lived isolated
/// engine process. Never shows site latency unless the site answered TLS.
pub fn probe_spec(
    spec: &ManagedSpec,
    site: Option<&str>,
    dns: Option<&DnsConfig>,
    resolver: Option<&HostResolver>,
) -> Probe {
    let bin = match resolve_verified_binary() {
        Ok(b) => b,
        Err(reason) => return Probe { level: Level::Fail, text: reason.into(), millis: None },
    };
    let effective_resolver = resolver.cloned().or_else(|| shared().active_resolver());
    let Some(ip) = resolve_host_ipv4(spec.host(), effective_resolver.as_ref()) else {
        return Probe { level: Level::Fail, text: "解析不了代理服务器地址".into(), millis: None };
    };

    let site = site.map(str::trim).filter(|s| !s.is_empty());
    let Some(site) = site else {
        // Without a site rule we cannot verify upstream handshake on lazy protocols
        // (Trojan / VLESS / SS2022) without inventing a destination.
        return Probe {
            level: Level::Ok,
            text: format!("{} 配置格式已核对，未填网站规则，暂未测连通性", spec.kind().label()),
            millis: None,
        };
    };

    for _attempt in 0..3 {
        let Ok(ports) = free_loopback_ports(1) else {
            return Probe { level: Level::Fail, text: "无法分配本机临时端口".into(), millis: None };
        };
        let port = ports[0];
        let (Ok(user), Ok(pass)) = (random_hex(8), random_hex(16)) else {
            return Probe { level: Level::Fail, text: "无法生成随机凭据".into(), millis: None };
        };
        let entrance = BuiltEntrance {
            inbound_tag: "in-probe".into(),
            outbound_tag: "out-probe".into(),
            listen_port: port,
            username: user.clone(),
            password: pass.clone(),
            resolved_ip: ip,
            bind_interface: None,
            spec: spec.clone(),
        };
        let ids = match nobody_ids() {
            Ok(ids) => ids,
            Err(reason) => return Probe { level: Level::Fail, text: reason.into(), millis: None },
        };
        let config = build_engine_config(&[entrance]);
        let mut child = match spawn_engine(&bin, &config, ids) {
            Ok(c) => c,
            Err(e) => {
                return Probe {
                    level: Level::Fail,
                    text: format!("无法启动代理组件（{e}）"),
                    millis: None,
                };
            }
        };
        let last_err = Arc::new(std::sync::Mutex::new(None));
        if let Some(stderr) = child.stderr.take() {
            drain_stderr(stderr, last_err.clone());
        }
        let lease = GenerationLease::new(0, child);
        match verify_entrances_ready(&lease, &[(port, user.clone(), pass.clone())], &last_err, Duration::from_secs(4)) {
            Ok(()) => {
                let server = Server {
                    kind: Kind::Socks5,
                    host: Ipv4Addr::LOCALHOST.to_string(),
                    port,
                    auth: Some((user, pass)),
                };
                let result = probe_through_entrance(&server, Some(site), dns);
                lease.terminate_now();
                return result;
            }
            Err("port-conflict") => {
                lease.terminate_now();
                continue;
            }
            Err(reason) => {
                lease.terminate_now();
                return Probe { level: Level::Fail, text: reason.into(), millis: None };
            }
        }
    }
    Probe { level: Level::Fail, text: "代理组件端口冲突，无法完成检测".into(), millis: None }
}

fn probe_through_entrance(server: &Server, site: Option<&str>, dns: Option<&DnsConfig>) -> Probe {
    let site = site.map(str::trim).filter(|s| !s.is_empty());
    let Some(site) = site else {
        return Probe {
            level: Level::Ok,
            text: "已就绪，未填网站规则，暂未测网站延迟".into(),
            millis: None,
        };
    };
    let mut result = crate::split_proxy::probe(server, Some(site), dns);
    if result.level == Level::Warn {
        // Local SOCKS5 always succeeded; a classified or generic SOCKS5 error from
        // the managed engine means the upstream proxy handshake/dial failed, not
        // "the proxy works and only this site failed".
        if result.text.contains("证书对不上")
            || result.text.contains("认证失败")
            || result.text.contains("连不上服务器")
            || result.text.contains("TLS 握手中断")
            || result.text.contains("指定的网络接口不可用")
            || result.text.contains("代理报告连接失败")
            || result.text.contains("代理拒绝")
        {
            result.level = Level::Fail;
            if let Some((_, detail)) = result.text.split_once('：') {
                result.text = detail.to_owned();
            }
        } else if result.text.contains("收到非预期的网站回应") {
            result.level = Level::Fail;
            result.text = "服务器没认这个密码或凭据（返回了非预期回应）".into();
        }
    }
    result
}

fn is_transport_failure(text: &str) -> bool {
    text.contains("连不上服务器") || text.contains("TLS 握手中断")
}
