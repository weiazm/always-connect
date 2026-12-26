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
            if result.level == Level::Ok && prefer_tunnel && tunnel.is_some() {
                result.text = format!("直连不通，正经 Cisco 连接（{}）", result.text);
            } else if result.level != Level::Ok && should_try_alternate_road(&result.text) {
                if !prefer_tunnel {
                    if let Some(alt) = tunnel.as_ref() {
                        let mut retry = probe_through_entrance(alt, site, dns);
                        if retry.level == Level::Ok {
                            retry.text = format!("直连不通，正经 Cisco 连接（{}）", retry.text);
                            result = retry;
                        }
                    }
                } else if tunnel.is_some() {
                    let retry = probe_through_entrance(&local, site, dns);
                    if retry.level == Level::Ok {
                        result = retry;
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

    let tunnel_if = spec
        .allows_via_cisco()
        .then(|| shared().active_tunnel_interface())
        .flatten();
    let needed_ports = if tunnel_if.is_some() { 2 } else { 1 };

    for _attempt in 0..3 {
        let Ok(ports) = free_loopback_ports(needed_ports) else {
            return Probe { level: Level::Fail, text: "无法分配本机临时端口".into(), millis: None };
        };
        let port = ports[0];
        let (Ok(user), Ok(pass)) = (random_hex(8), random_hex(16)) else {
            return Probe { level: Level::Fail, text: "无法生成随机凭据".into(), millis: None };
        };
        let mut entrances = vec![BuiltEntrance {
            inbound_tag: "in-probe".into(),
            outbound_tag: "out-probe".into(),
            listen_port: port,
            username: user.clone(),
            password: pass.clone(),
            resolved_ip: ip,
            bind_interface: None,
            spec: spec.clone(),
        }];
        let mut ready_checks = vec![(port, user.clone(), pass.clone())];
        let mut tunnel_server = None;
        if let Some(iface) = tunnel_if.as_ref() {
            let (Ok(t_user), Ok(t_pass)) = (random_hex(8), random_hex(16)) else {
                return Probe { level: Level::Fail, text: "无法生成随机凭据".into(), millis: None };
            };
            let t_port = ports[1];
            entrances.push(BuiltEntrance {
                inbound_tag: "in-probe-tunnel".into(),
                outbound_tag: "out-probe-tunnel".into(),
                listen_port: t_port,
                username: t_user.clone(),
                password: t_pass.clone(),
                resolved_ip: ip,
                bind_interface: Some(iface.clone()),
                spec: spec.clone(),
            });
            ready_checks.push((t_port, t_user.clone(), t_pass.clone()));
            tunnel_server = Some(Server {
                kind: Kind::Socks5,
                host: Ipv4Addr::LOCALHOST.to_string(),
                port: t_port,
                auth: Some((t_user, t_pass)),
                via_cisco: false,
                bind_interface: None,
            });
        }
        let ids = match nobody_ids() {
            Ok(ids) => ids,
            Err(reason) => return Probe { level: Level::Fail, text: reason.into(), millis: None },
        };
        let config = build_engine_config(&entrances);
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
        match verify_entrances_ready(&lease, &ready_checks, &last_err, Duration::from_secs(4)) {
            Ok(()) => {
                let server = Server {
                    kind: Kind::Socks5,
                    host: Ipv4Addr::LOCALHOST.to_string(),
                    port,
                    auth: Some((user, pass)),
                    via_cisco: false,
                    bind_interface: None,
                };
                let mut result = probe_through_entrance(&server, Some(site), dns);
                if let Some(t_srv) = tunnel_server.as_ref() {
                    if result.level == Level::Ok {
                        let t_res = probe_through_entrance(t_srv, Some(site), dns);
                        if t_res.level != Level::Ok {
                            let hint = if t_res.text.contains("TLS 握手中断") {
                                "可能受公司出口策略拦截，建议改用 VLESS-Reality 或 SS2022"
                            } else {
                                "直连不通时可能无法经 Cisco 兜底"
                            };
                            result.level = Level::Warn;
                            result.text = format!(
                                "直连可用，但经 Cisco 隧道检测失败（{}；{}）",
                                t_res.text, hint
                            );
                        }
                    } else if should_try_alternate_road(&result.text) {
                        let mut t_res = probe_through_entrance(t_srv, Some(site), dns);
                        if t_res.level == Level::Ok {
                            t_res.text = format!("直连不通，已确认经 Cisco 隧道可用（{}）", t_res.text);
                            result = t_res;
                        }
                    }
                }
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

/// True when a probe failure on one road may be caused by network blocking,
/// RST, or post-connect packet drop on 0-RTT protocols (e.g. Shadowsocks 2022)
/// and should be retried via the alternate road (DESIGN §131).
pub(crate) fn should_try_alternate_road(text: &str) -> bool {
    if text.contains("证书对不上")
        || text.contains("认证失败")
        || text.contains("自定义 DNS 设置无效")
        || text.contains("网站名无效")
        || text.contains("域名不存在")
        || text.contains("代理拒绝")
    {
        return false;
    }
    text.contains("连不上服务器")
        || text.contains("TLS 握手中断")
        || text.contains("代理报告连接失败")
        || text.contains("DNS 没有回应")
        || text.contains("DNS 查询失败")
        || text.contains("DNS 没有给出可用的地址")
        || text.contains("网站没有回应")
        || text.contains("收到非预期的网站回应")
        || text.contains("服务器没认这个密码或凭据")
}
