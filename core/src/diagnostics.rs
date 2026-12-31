//! Build the public diagnostic report from fixed labels and bounded metadata.
use serde_json::Value;
use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt::Write;

const UNKNOWN: &str = "未知";
const NOT_REPORTED: &str = "未提供";
const MAX_ROWS: usize = 512;
const MAX_COUNT: u64 = 1_000_000;
const MAX_SECONDS: f64 = 315_576_000.0;
const MAX_INPUT_BYTES: usize = 4 * 1024 * 1024;

struct Section {
    id: &'static str,
    title: &'static str,
    render: fn(&Value, &mut String),
}

const SECTIONS: &[Section] = &[
    Section {
        id: "app",
        title: "应用与后台服务",
        render: app,
    },
    Section {
        id: "connection",
        title: "连接",
        render: connection,
    },
    Section {
        id: "split",
        title: "分流直连与局域网",
        render: split,
    },
    Section {
        id: "proxy",
        title: "分流代理",
        render: proxy,
    },
    Section {
        id: "egress",
        title: "出口保护",
        render: egress,
    },
    Section {
        id: "dns",
        title: "DNS",
        render: dns,
    },
    Section {
        id: "routing.changes",
        title: "规则生效记录（最近 10 次）",
        render: routing_changes,
    },
    Section {
        id: "on_demand",
        title: "按需连接",
        render: on_demand,
    },
    Section {
        id: "geodata",
        title: "网站清单",
        render: geodata,
    },
    Section {
        id: "certificate",
        title: "登录证书",
        render: certificate,
    },
    Section {
        id: "checkup",
        title: "体检",
        render: checkup,
    },
    Section {
        id: "control.diagnostics",
        title: "命令行控制通道",
        render: control,
    },
    Section {
        id: "drops",
        title: "掉线历史",
        render: drops,
    },
    Section {
        id: "route.ledger",
        title: "路由台账（脱敏汇总）",
        render: route_ledger,
    },
    Section {
        id: "network.incidents",
        title: "最近网络现场（脱敏摘要）",
        render: network_incidents,
    },
    Section {
        id: "events",
        title: "最近事件（14 天内，最多 200 条）",
        render: events,
    },
];

fn route_ledger(data: &Value, out: &mut String) {
    let Ok(summary) = serde_json::from_value::<crate::route_owner::LedgerSummary>(
        data["route.ledger"].clone(),
    ) else {
        writeln!(out, "{NOT_REPORTED}").unwrap();
        return;
    };
    if !summary.ledger_present && summary.pending_cleanup == 0 {
        writeln!(out, "无活跃台账").unwrap();
        return;
    }
    let _ = writeln!(out, "开机标识匹配：{}", if summary.boot_matched { "是" } else { "否" });
    let _ = writeln!(out, "隧道默认路由：{}", if summary.tunnel_route { "有" } else { "无" });
    let _ = writeln!(out, "直连路由条数：{}", summary.direct_routes);
    let _ = writeln!(out, "代理路由条数：{}", summary.proxy_routes);
    let _ = writeln!(out, "待清理记录：{}", summary.pending_cleanup);
}

fn network_incidents(data: &Value, out: &mut String) {
    let reports = crate::network_snapshot::read::sanitized_summaries(&data["network.incidents"]);
    if reports.is_empty() { writeln!(out, "{NOT_REPORTED}").unwrap(); }
    for report in reports {
        let _ = writeln!(out, "{} {}", crate::relay_log::stamp(report["at"].as_u64().unwrap_or(0)), report);
    }
}

fn events(data: &Value, out: &mut String) {
    use crate::event_history::{format_entry, sanitized, Entry};

    let mut rows = Vec::new();
    for source in ["helper", "app"] {
        rows.extend(sanitized(&data["events"][source]).into_iter().map(|row| (row, Some(source))));
    }
    rows.sort_by_key(|(row, _)| row.at);
    let mut merged: Vec<(Entry, Option<&str>)> = Vec::with_capacity(rows.len());
    for (row, source) in rows {
        let duplicate = row.attempt.and_then(|attempt| {
            // Pair the oldest eligible record first so it does not age out
            // while a newer record could still pair with the next event.
            merged.iter_mut().rev()
                .take_while(|(prior, _)| row.at - prior.at <= 2)
                .filter(|(prior, prior_source)| {
                    prior_source.is_some() && *prior_source != source
                        && prior.attempt == Some(attempt)
                        && prior.code == row.code && prior.detail == row.detail && prior.index == row.index
                })
                .last()
        });
        if let Some((prior, prior_source)) = duplicate {
            prior.count = prior.count.max(row.count);
            // Each row can match only once, preserving other events from the same source.
            *prior_source = None;
        } else {
            merged.push((row, source));
        }
    }
    if merged.is_empty() { writeln!(out, "{NOT_REPORTED}").unwrap(); }
    for (row, _) in merged.iter().skip(merged.len().saturating_sub(200)) {
        let _ = writeln!(out, "{}", format_entry(row));
    }
}

/// Malformed or oversized JSON has no report. A missing or unknown field in
/// a valid snapshot affects only that field, without exposing the input.
pub fn report(json: &str) -> Option<String> {
    if json.len() > MAX_INPUT_BYTES {
        return None;
    }
    let data: Value = serde_json::from_str(json).ok()?;
    data.as_object()?;
    let mut out = "AlwaysConnect 诊断包（脱敏状态与体检结果）\n".to_owned();
    writeln!(
        out,
        "导出时间（UTC）：{}",
        timestamp(&data["at"]).as_deref().unwrap_or(UNKNOWN)
    )
    .unwrap();
    for section in SECTIONS {
        writeln!(out, "\n[{}] {}", section.id, section.title).unwrap();
        (section.render)(&data, &mut out);
    }
    Some(out)
}

fn app(data: &Value, out: &mut String) {
    let app = &data["app"];
    let arch = match app["arch"].as_str() {
        Some("arm64") => "Apple Silicon（arm64）",
        Some("x86_64") => "Intel（x86_64）",
        _ => UNKNOWN,
    };
    writeln!(
        out,
        "App 版本：{}\n系统：macOS {} · {arch}",
        version(&app["version"]),
        version(&app["os"])
    )
    .unwrap();
    writeln!(
        out,
        "后台服务已安装：{}\n后台服务与 App 匹配：{}\n后台服务可用：{}\n后台服务版本：{}",
        yes_no(&app["helperInstalled"]),
        yes_no(&app["helperMatches"]),
        yes_no(&app["helperAvailable"]),
        version(&data["splitStatus"]["helperVersion"])
    )
    .unwrap();
}

fn control(data: &Value, out: &mut String) {
    let control = &data["control"];
    let state = match control["state"].as_str() {
        Some("listening") => "可用",
        Some("stopped" | "unavailable") => "未监听",
        Some("unsigned") => "缺少签名证书",
        _ => UNKNOWN,
    };
    let source = match control["source"].as_str() {
        Some("cli") => "cli",
        Some("ui") => "ui",
        Some("none") => "无",
        _ => UNKNOWN,
    };
    writeln!(out, "控制通道：{state}\n最近记录的命令行修改来源：{source}").unwrap();
}

fn connection(data: &Value, out: &mut String) {
    let row = &data["connection"];
    let state = match row["state"].as_i64() {
        _ if row["gatewayTrustFailed"].as_bool() == Some(true) => "网关证书校验失败",
        Some(0) => "已断开",
        Some(1) => "连接中",
        Some(2) => "认证中",
        Some(3) => "等待批准",
        Some(4) => "已连接",
        Some(5) => "重连中",
        _ => "状态未知",
    };
    let minutes = seconds(&row["seconds"]).map(|n| format!("{} 分钟", (n / 60.0) as u64));
    writeln!(
        out,
        "连接方式：{}\n状态：{}（{}）\n本次连接时长：{}",
        engine(&row["engine"]),
        state,
        detail(&row["detail"]),
        minutes.as_deref().unwrap_or(NOT_REPORTED)
    )
    .unwrap();
    writeln!(
        out,
        "断线保护：{}\n网络已暂停：{}\n启动自动连接：{}",
        on_off(&row["dropProtection"]),
        yes_no(&row["networkHeld"]),
        on_off(&row["autoConnect"])
    )
    .unwrap();
    pre_protection_flows(&data["splitStatus"]["preProtectionFlows"], out);
}

fn safe_proc_name(value: &Value) -> Option<String> {
    let text = value.as_str()?.trim();
    if text.is_empty() || text.len() > 64 {
        return None;
    }
    if !text.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b' ')) {
        return None;
    }
    if text.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    Some(text.to_owned())
}

fn pre_protection_flows(row: &Value, out: &mut String) {
    if !row.is_object() {
        return;
    }
    let status = match row["status"].as_str() {
        Some("checking") => "正在确认",
        Some("clear") => "无残留",
        Some("detected") => "发现残留",
        Some("unknown") => "未知",
        _ => return,
    };
    let before = match row["filterStateBefore"].as_str() {
        Some("empty") => "空",
        Some("pf_present") => "已含pf",
        _ => "未知",
    };
    let user_flows = row["userFlowCount"].as_u64().unwrap_or(0);
    let sys_flows = row["systemFlowCount"].as_u64().unwrap_or(0);
    let unparsed = row["unparsedPhysicalRows"].as_u64().unwrap_or(0);
    let raw_user = if !list(&row["userDisplayApps"]).is_empty() {
        list(&row["userDisplayApps"])
    } else {
        list(&row["userApps"])
    };
    let user_apps: Vec<String> = raw_user.iter().take(16).filter_map(safe_proc_name).collect();
    let sys_procs: Vec<String> = list(&row["systemProcesses"]).iter().take(16).filter_map(safe_proc_name).collect();
    let extra = if unparsed > 0 {
        format!("，未识别物理网卡记录 {unparsed} 条")
    } else {
        String::new()
    };
    writeln!(
        out,
        "开机前用户态旧连接：{status}（启动前 filter_state={before}，用户程序 {user_flows} 条 [{}]，系统后台 {sys_flows} 条 [{}]{extra}）",
        user_apps.join("、"),
        sys_procs.join("、")
    )
    .unwrap();
}

fn split(data: &Value, out: &mut String) {
    let row = &data["split"];
    writeln!(
        out,
        "直连条目：{}\n例外：{}\n分流直连已暂停：{}\n局域网直连：{}",
        count(&row["entries"]),
        count(&row["exceptions"]),
        yes_no(&row["paused"]),
        on_off(&row["lan"])
    )
    .unwrap();
}

fn proxy(data: &Value, out: &mut String) {
    let rows = list(&data["proxies"]);
    let count_kind = |kind| {
        rows.iter()
            .filter(|r| r["kind"].as_str() == Some(kind))
            .count()
    };
    let enabled = rows
        .iter()
        .filter(|r| r["enabled"].as_bool() == Some(true))
        .count();
    let status = &data["splitStatus"];
    let tunnel = &status["proxyTun"];
    let traffic: HashMap<_, _> = list(&status["proxyHealth"])
        .iter()
        .filter_map(|r| Some((r["key"].as_str()?, r)))
        .collect();
    let standalone = status["proxyOnly"]
        .as_bool()
        .or_else(|| data["proxyOnly"].as_bool())
        .map_or(UNKNOWN, |active| if active { "是" } else { "否" });
    let kind_counts = [
        ("socks5", "SOCKS5"),
        ("http", "HTTP"),
        ("hysteria2", "Hysteria2"),
        ("trojan", "Trojan"),
        ("vless", "VLESS-Reality"),
        ("anytls", "AnyTLS"),
        ("ss2022", "SS2022"),
        ("tuic", "TUIC"),
        ("vmess", "VMess-WS"),
    ];
    let mut breakdown = vec![
        format!("SOCKS5 {}", count_kind("socks5")),
        format!("HTTP {}", count_kind("http")),
        format!("Hysteria2 {}", count_kind("hysteria2")),
        format!("Trojan {}", count_kind("trojan")),
    ];
    for (raw, label) in &kind_counts[4..] {
        let n = count_kind(raw);
        if n > 0 {
            breakdown.push(format!("{label} {n}"));
        }
    }
    writeln!(
        out,
        "代理：{} 个（{}），启用 {enabled} 个",
        rows.len(),
        breakdown.join("，")
    )
    .unwrap();
    writeln!(
        out,
        "分流代理已暂停：{}\n只开代理：{standalone}",
        yes_no(&data["proxiesPaused"])
    )
    .unwrap();
    if let Some(engine) = status.get("proxyEngine").filter(|v| v.is_object()) {
        let running = yes_no(&engine["running"]);
        let nodes = engine["nodes"].as_u64().unwrap_or(0);
        writeln!(out, "托管代理引擎：运行中={running}，节点={nodes}").unwrap();
    }
    if tunnel.is_object() {
        let interface = tunnel["interface"].as_str().filter(|name| crate::route_owner::is_tunnel(name)).unwrap_or(UNKNOWN);
        let probe = tunnel["probeOk"].as_bool().map_or("尚未核对", |ok| if ok { "通过" } else { "失败" });
        writeln!(out, "代理网卡：{interface}，确认路由 {} 条，单地址路由 {} 条，自检{probe}",
            count(&tunnel["routeCount"]), count(&tunnel["unparkedHosts"])).unwrap();
    }
    for (i, row) in rows.iter().enumerate() {
        let kind = match row["kind"].as_str() {
            Some("socks5") => "SOCKS5",
            Some("http") => "HTTP",
            Some("hysteria2") => "Hysteria2",
            Some("trojan") => "Trojan",
            Some("vless") => "VLESS-Reality",
            Some("anytls") => "AnyTLS",
            Some("ss2022") => "SS2022",
            Some("tuic") => "TUIC",
            Some("vmess") => "VMess-WS",
            _ => UNKNOWN,
        };
        let observed = row["key"]
            .as_str()
            .and_then(|key| traffic.get(key))
            .copied()
            .unwrap_or(&Value::Null);
        let passed = observed["okAt"].as_f64();
        let failed = observed["failedAt"].as_f64();
        let health = match (passed, failed, row["health"].as_str()) {
            (Some(ok), fail, _) if fail.is_none_or(|fail| ok > fail) => "可用",
            (_, Some(_), Some("fail")) => "不可用",
            (_, Some(_), _) => "部分可用",
            (_, _, Some("ok")) => "可用",
            (_, _, Some("warn")) => "部分可用",
            (_, _, Some("fail")) => "不可用",
            _ => UNKNOWN,
        };
        let mut notes = Vec::new();
        if observed["tunnel"].as_bool() == Some(true) {
            notes.push("经 Cisco");
        } else if observed["fallback"].is_u64() || observed["skipped"].as_bool() == Some(true) {
            notes.push("已改用备用");
        }
        let suffix = if notes.is_empty() {
            String::new()
        } else {
            format!(" · {}", notes.join(" · "))
        };
        writeln!(
            out,
            "- 代理 {} · {kind} · {} · {health}{suffix}",
            i + 1,
            on_off(&row["enabled"])
        )
        .unwrap();
    }
}

fn egress(data: &Value, out: &mut String) {
    let config = &data["egress"];
    let status = &data["egressStatus"];
    let groups = list(&config["groups"]);
    let states: HashMap<_, _> = list(&status["groups"])
        .iter()
        .filter_map(|g| Some((g["id"].as_u64()?, g["state"].as_str()?)))
        .collect();
    let enabled = groups
        .iter()
        .filter(|g| g["enabled"].as_bool() == Some(true))
        .count();
    writeln!(
        out,
        "总开关：{}\n正在运行：{}\n规则：{} 条，启用 {enabled} 条",
        on_off(&config["enabled"]),
        yes_no(&status["running"]),
        groups.len()
    )
    .unwrap();
    for (i, group) in groups.iter().enumerate() {
        let state = match group["id"].as_u64().and_then(|id| states.get(&id)).copied() {
            Some("ok") => "正常",
            Some("blocked") => "有拦截",
            Some("unavailable") => "不可用",
            _ => UNKNOWN,
        };
        writeln!(
            out,
            "- 规则 {} · {} · {state}",
            i + 1,
            on_off(&group["enabled"])
        )
        .unwrap();
    }
    let mut records = list(&status["records"])
        .iter()
        .filter_map(|block| {
            if block["started"].as_f64()? <= 0.0 {
                return None;
            }
            Some((timestamp(&block["started"])?, block))
        })
        .take(10)
        .peekable();
    if records.peek().is_none() {
        out.push_str("出口保护拦截记录：暂无可用记录\n");
    } else {
        out.push_str("出口保护拦截记录（UTC）：\n");
        for (start, block) in records {
            let end = block["ended"]
                .as_f64()
                .filter(|end| Some(*end) >= block["started"].as_f64())
                .and_then(|_| timestamp(&block["ended"]));
            writeln!(
                out,
                "- {start} → {}，{} 台服务器出口不对",
                end.as_deref().unwrap_or("尚未恢复"),
                list(&block["observed"]).len()
            )
            .unwrap();
        }
    }
}

fn dns(data: &Value, out: &mut String) {
    let health: HashMap<_, _> = list(&data["splitStatus"]["dnsHealth"])
        .iter()
        .filter_map(|h| Some((h["route"].as_str()?, h)))
        .collect();
    writeln!(
        out,
        "走公司 DNS 的本地规则：{} 条",
        count(&data["companyDNSRules"])
    )
    .unwrap();
    dns_line(
        out,
        "Cisco",
        &data["tunnelDNS"],
        health.get("tunnel").copied(),
    );

    for (i, proxy) in list(&data["proxies"]).iter().enumerate() {
        let row = proxy["activeIndex"]
            .as_u64()
            .and_then(|n| health.get(format!("proxy:{n}").as_str()).copied())
            .filter(|h| h["proxyKey"].is_null() || h["proxyKey"] == proxy["key"]);
        dns_line(out, &format!("代理 {}", i + 1), &proxy["dns"], row);
    }
    for (i, rule) in list(&data["egress"]["groups"]).iter().enumerate() {
        let row = rule["id"]
            .as_u64()
            .and_then(|id| health.get(format!("egress:{id}").as_str()).copied());
        dns_line(out, &format!("出口保护规则 {}", i + 1), &rule["dns"], row);
    }
}

fn dns_line(out: &mut String, route: &str, config: &Value, health: Option<&Value>) {
    let (protocol_id, protocol) = match config["doh"].as_bool() {
        Some(false) => ("plain", "普通 DNS"),
        Some(true) => ("doh", "DoH"),
        None => {
            writeln!(out, "- {route}：使用线路默认 DNS").unwrap();
            return;
        }
    };
    let fallback = match config["fallback"].as_str() {
        Some("routeDefault") => "线路默认",
        Some("tunnel") => "隧道 DNS",
        Some("custom") => "指定 DNS",
        Some("off") => "关",
        _ => UNKNOWN,
    };
    write!(
        out,
        "- {route}：自定义{protocol}，备用：{}，回落：{fallback}",
        yes_no(&config["backup"])
    )
    .unwrap();
    if let Some(h) = health.filter(|h| h["protocol"].as_str() == Some(protocol_id)) {
        let using = match h["using"].as_str() {
            Some("primary") => "首选",
            Some("backup") => "备用",
            _ => UNKNOWN,
        };
        let error = match h["lastError"].as_str() {
            None if h["lastError"].is_null() => "无",
            Some("timeout") => "超时",
            Some("certificate") => "证书错误",
            Some("connectionRefused") => "连接被拒",
            Some("invalidReply") => "无效应答",
            Some("serverFailure") => "服务器故障",
            _ => UNKNOWN,
        };
        writeln!(out, "；当前：{using}，近期全失败：{}，最近错误：{error}，首选成功/失败：{}/{}，备用成功/失败：{}/{}，回落：{} 次",
            yes_no(&h["allFailing"]), count(&h["primaryOk"]), count(&h["primaryFail"]),
            count(&h["backupOk"]), count(&h["backupFail"]), count(&h["fallbackUsed"])).unwrap();
    } else {
        out.push_str("；运行状态未提供\n");
    }
}

fn routing_changes(data: &Value, out: &mut String) {
    let history = data["splitStatus"]["reroute"]["recent"].as_array();
    let entries = history.map_or(&[][..], |rows| &rows[rows.len().saturating_sub(10)..]);
    let labels = [
        crate::reroute::RULES,
        crate::reroute::PROTECTION,
        crate::reroute::CONNECTION,
        crate::reroute::NETWORK,
        crate::reroute::DROP_PROTECTION,
        crate::reroute::DNS_RECOVERED,
    ];
    if entries.is_empty() {
        out.push_str("无记录\n");
    }
    for entry in entries {
        let time = timestamp(&entry["at"]).unwrap_or_else(|| UNKNOWN.into());
        let reasons = list(&entry["reasons"]);
        let reason = labels.iter().copied()
            .filter(|label| reasons.iter().any(|item| item.as_str() == Some(*label)))
            .collect::<Vec<_>>().join("、");
        let reason = if reason.is_empty() { UNKNOWN } else { &reason };
        let dns = if entry["dnsFlushed"].as_bool() == Some(true) { "已执行" } else { "未确认" };
        let check = if entry["connectionsChecked"].as_bool() == Some(true) { "" } else { "，连接表未确认" };
        writeln!(
            out,
            "- {time} {reason}，DNS 刷新{dns}，关闭 {} 条，未关闭 {} 条，通知 UDP {} 条{check}",
            count(&entry["cut"]), count(&entry["failed"]), count(&entry["udpNotified"]),
        ).unwrap();
    }
}

fn on_demand(data: &Value, out: &mut String) {
    let row = &data["onDemand"];
    writeln!(
        out,
        "按需连接：{}\n规则：{} 条\n按需连接已暂停：{}",
        on_off(&row["enabled"]),
        count(&row["rules"]),
        yes_no(&row["paused"])
    )
    .unwrap();
}

fn geodata(data: &Value, out: &mut String) {
    let row = &data["geodata"];
    // The public release tag is a fourteen-digit UTC timestamp.
    let tag = row["version"]
        .as_str()
        .filter(|tag| {
            if tag.len() != 14 || !tag.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
            ("2000"..="2199").contains(&&tag[..4])
                && ("01"..="12").contains(&&tag[4..6])
                && ("01"..="31").contains(&&tag[6..8])
                && ("00"..="23").contains(&&tag[8..10])
                && ("00"..="59").contains(&&tag[10..12])
                && ("00"..="59").contains(&&tag[12..14])
        })
        .unwrap_or(NOT_REPORTED);
    writeln!(
        out,
        "网站清单版本：{tag}\n自动更新：{}",
        on_off(&row["autoUpdate"])
    )
    .unwrap();
}

fn certificate(data: &Value, out: &mut String) {
    let row = &data["certificate"];
    let expiry = match (row["selected"].as_bool(), row["daysRemaining"].as_f64()) {
        (None, _) => "不适用",
        (Some(false), _) => "未选",
        (Some(true), Some(days)) if days.abs() > 365_250.0 => UNKNOWN,
        (Some(true), Some(days)) if days <= 0.0 => "已过期",
        (Some(true), Some(days)) if days < 7.0 => "少于 7 天",
        (Some(true), Some(days)) if days <= 30.0 => "7–30 天",
        (Some(true), Some(_)) => "超过 30 天",
        _ => UNKNOWN,
    };
    writeln!(
        out,
        "已选登录证书：{}\n证书有效期：{expiry}",
        yes_no(&row["selected"])
    )
    .unwrap();
}

fn checkup(data: &Value, out: &mut String) {
    let Some(rows) = data["checkup"].as_array() else {
        out.push_str("导出时未体检\n");
        return;
    };
    for row in rows.iter().take(MAX_ROWS) {
        let id = checkup_id(&row["id"], &row["item"]);
        let state = match (
            row["warning"].as_bool(),
            row["informational"].as_bool(),
            row["passed"].as_bool(),
        ) {
            (Some(true), _, _) => "留意",
            (_, Some(true), _) => "信息",
            (_, _, Some(true)) => "通过",
            (_, _, Some(false)) => "失败",
            _ => "无结果",
        };
        writeln!(out, "- {id}：{state}").unwrap();
    }
    if rows.is_empty() {
        out.push_str("本次体检没有可用结果\n");
    }
}

pub(crate) fn checkup_id(id: &Value, legacy_item: &Value) -> &'static str {
    const IDS: &[&str] = &[
        "connection.tunnel",
        "connection.default_route",
        "connection.bound_route",
        "connection.gateway",
        "connection.local",
        "protection.rules",
        "protection.pf",
        "protection.anchor",
        "protection.states",
        "protection.pre_flows",
        "protection.ipv6",
        "protection.peer_tunnels",
        "split.direct_table",
        "split.direct_routes",
        "proxy.tun",
        "proxy.dns",
        "proxy.health",
        "egress.state",
        "dns.custom",
        "dns.company",
        "dns.forwarder",
        "dns.system_routing",
        "dns.lan_overlap",
        "probe.control",
        "probe.dns",
        "probe.physical",
        "probe.ipv6",
        "probe.local_dns",
        "probe.unavailable",
        "helper.version",
        "certificate.expiry",
        "geodata.version",
        "connection.neighbors",
        "router.reachable",
        "connection.lan",
        "connection.quality",
        "checkup.service",
        "checkup.timeout",
    ];
    if let Some(id) = id.as_str() {
        return IDS
            .iter()
            .copied()
            .find(|known| *known == id)
            .unwrap_or("unknown");
    }
    // Older services supply only an item label. Match complete fixed labels
    // from both kinds of checks without returning the label itself.
    match legacy_item.as_str() {
        Some("当前 VPN 路径") => "connection.tunnel",
        Some("默认路由指向隧道" | "默认路由指向当前隧道") => {
            "connection.default_route"
        }
        Some("绑定 VPN 网卡的 UDP/TCP 路径") => "connection.bound_route",
        Some("pf 锚点已装载" | "当前拦截规则与调用链" | "断线保护规则调用链已确认") => {
            "protection.anchor"
        }
        Some("pf 已开启") => "protection.pf",
        Some("网关经物理口直连" | "网关经当前物理口直连") => "connection.gateway",
        Some("公司 DNS 配置与绑定路径") => "dns.company",
        Some("已有防火墙状态不影响外部拦截") => "protection.states",
        Some("实际防火墙配置与当前策略一致" | "断线保护") => "protection.rules",
        Some("物理公网 IPv6 受保护") => "protection.ipv6",
        Some("其他 VPN 隧道兼容") => "protection.peer_tunnels",
        Some("实际直连放行名单一致") => "split.direct_table",
        Some("实际直连路由与当前网关一致") => "split.direct_routes",
        Some("分流代理域名接管") => "proxy.dns",
        Some("系统实际经过本机域名转发") => "dns.system_routing",
        Some("局域网与公司内网网段检查") => "dns.lan_overlap",
        Some("主动探测") => "probe.unavailable",
        Some("主动探测：普通程序经 VPN 上网") => "probe.control",
        Some("主动探测：DNS 不能绕过本机转发器") => "probe.dns",
        Some("主动探测：物理网卡不能直连外网") => "probe.physical",
        Some("主动探测：IPv6 外网" | "主动探测：IPv6 外网被拦") => "probe.ipv6",
        Some("主动探测：本地 DNS") => "probe.local_dns",
        _ => "unknown",
    }
}

fn drops(data: &Value, out: &mut String) {
    let history = list(&data["drops"]);
    let history = &history[history.len().saturating_sub(10)..];
    writeln!(out, "掉线记录（UTC）：{} 次", history.len()).unwrap();
    for drop in history {
        let outcome = match drop["outcome"].as_str() {
            Some("recovered") => "已恢复",
            Some("failed") => "未恢复",
            Some("stoppedByUser") => "手动断开",
            Some("quit") => "退出 App",
            None if drop["outcome"].is_null() => "已恢复（旧记录）",
            _ => "结果未知",
        };
        writeln!(
            out,
            "- {} → {}：{outcome}，{}，连接重试 {} 轮，等待登录确认 {} 次；原因：{}{}{}{}",
            timestamp(&drop["start"]).as_deref().unwrap_or(UNKNOWN),
            timestamp(&drop["end"]).as_deref().unwrap_or(UNKNOWN),
            engine(&drop["engine"]),
            count(&drop["retries"]),
            count(&drop["approvals"]),
            detail(&drop["reason"]),
            seconds(&drop["downSeconds"])
                .map(|n| format!("；实际掉线 {n:.1} 秒"))
                .unwrap_or_default(),
            drop["sleep"]
                .as_bool()
                .map(|sleep| if sleep {
                    "；睡眠期间：是"
                } else {
                    "；睡眠期间：否"
                })
                .unwrap_or_default(),
            drop["sleepDrops"]
                .as_u64()
                .filter(|n| drop["sleep"].as_bool() == Some(true) && (1..=MAX_COUNT).contains(n))
                .map(|n| format!("；睡眠期间断开 {n} 次"))
                .unwrap_or_default(),
        )
        .unwrap();
    }
}

fn list(value: &Value) -> &[Value] {
    value
        .as_array()
        .map_or(&[], |rows| &rows[..rows.len().min(MAX_ROWS)])
}

fn yes_no(value: &Value) -> &'static str {
    value
        .as_bool()
        .map_or(UNKNOWN, |on| if on { "是" } else { "否" })
}

fn on_off(value: &Value) -> &'static str {
    value
        .as_bool()
        .map_or(UNKNOWN, |on| if on { "开" } else { "关" })
}

fn count(value: &Value) -> String {
    value
        .as_u64()
        .filter(|&n| n <= MAX_COUNT)
        .map_or_else(|| UNKNOWN.into(), |n| n.to_string())
}

pub(crate) fn version(value: &Value) -> String {
    let parsed = value.as_str().filter(|s| s.len() <= 20).and_then(|s| {
        let mut parts = s.split('.');
        let mut numbers = [0u16; 3];
        for number in &mut numbers {
            let field = parts.next()?;
            if !field.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            *number = field.parse().ok()?;
        }
        parts.next().is_none().then_some(numbers)
    });
    parsed.map_or_else(
        || NOT_REPORTED.into(),
        |[major, minor, patch]| format!("{major}.{minor}.{patch}"),
    )
}

fn engine(value: &Value) -> &'static str {
    match value.as_str() {
        // Drops recorded before the native engine was removed (§124).
        Some("cisco") => "经 Cisco 客户端（旧版）",
        Some("own") => "Cisco",
        None if value.is_null() => "未记录连接方式",
        _ => "连接方式未知",
    }
}

pub(crate) fn detail(value: &Value) -> Cow<'static, str> {
    match value.as_str() {
        Some("等待网络恢复") => "等待网络恢复".into(),
        Some("本地网络恢复未确认，可点「恢复网络」") => {
            "本地网络恢复未确认，可点「恢复网络」".into()
        }
        Some(crate::oc_engine::challenge::CHALLENGE_DETAIL) => {
            crate::oc_engine::challenge::CHALLENGE_DETAIL.into()
        }
        other => {
            let text = other.unwrap_or("");
            if text.starts_with("VPN 网关连续断开连接") {
                "VPN 网关连续断开连接，已停止重连".into()
            } else if text.starts_with("VPN 网关主动断开连接") {
                "VPN 网关主动断开连接".into()
            } else {
                crate::oc_engine::login_failure_detail(text).map(Cow::Borrowed)
                    .or_else(|| crate::app_notice::known(text))
                    .unwrap_or_else(|| other_detail(text).into())
            }
        }
    }
}

/// Free-form reasons never leave this Mac: only their class does.
fn other_detail(text: &str) -> &'static str {
    let lower = text.to_ascii_lowercase();
    if text.is_empty() {
        "未记录"
    } else if lower.contains("no response") || lower.contains("timed out") {
        "未收到应答或连接超时"
    } else {
        "其他详情已省略"
    }
}

fn seconds(value: &Value) -> Option<f64> {
    let seconds = value.as_f64()?;
    (0.0..=MAX_SECONDS)
        .contains(&seconds)
        .then_some(if seconds == 0.0 { 0.0 } else { seconds })
}

fn timestamp(value: &Value) -> Option<String> {
    let seconds = value.as_f64()?;
    // Bound real record times to dates representable with a four-digit year.
    if !(-2_208_988_800.0..253_402_300_800.0).contains(&seconds) {
        return None;
    }
    let timestamp = seconds.floor() as libc::time_t;
    let mut tm = std::mem::MaybeUninit::<libc::tm>::uninit();
    // gmtime_r writes to our own struct and performs no timezone lookup.
    if unsafe { libc::gmtime_r(&timestamp, tm.as_mut_ptr()) }.is_null() {
        return None;
    }
    let tm = unsafe { tm.assume_init() };
    Some(format!(
        "{:04}-{:02}-{:02} {:02}:{:02}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn drop_history_formats_seconds_and_sleep_as_display_text() {
        let text = report(&json!({"drops": [
            {"downSeconds": 1.23456789, "sleep": true, "sleepDrops": 3},
            {"downSeconds": 7, "sleep": false, "sleepDrops": 1}
        ]}).to_string()).unwrap();
        assert!(text.contains("；实际掉线 1.2 秒；睡眠期间：是；睡眠期间断开 3 次"));
        assert!(text.contains("；实际掉线 7.0 秒；睡眠期间：否\n"));
        assert!(!text.contains("1.23456789"));
    }

    #[test]
    fn records_of_the_retired_native_engine_stay_readable() {
        let text = report(&json!({"connection": {"engine": "own"}, "timeline": "last-tick-state=Connected\n",
            "drops": [{"engine": "cisco", "outcome": "failed", "retries": 2, "reason": ">> error: secret host timed out"}]})
            .to_string()).unwrap();
        assert!(text.contains("未恢复，经 Cisco 客户端（旧版），连接重试 2 轮"));
        assert!(text.contains("原因：未收到应答或连接超时"));
        assert!(!text.contains("secret host") && !text.contains("last-tick-state"));
    }

    fn login_event() -> crate::event_history::Entry {
        use std::time::{SystemTime, UNIX_EPOCH};

        let at = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() - 60;
        crate::event_history::Entry {
            at, code: crate::event_history::Code::LoginStart, detail: None,
            attempt: Some(7), index: None, count: 1,
        }
    }

    #[test]
    fn events_pair_each_cross_source_duplicate_once() {
        use crate::event_history::{format_entry, Code, Entry};

        let login = login_event();
        let interleaved = Entry { at: login.at + 1, code: Code::RelayReady, ..login.clone() };
        let duplicate = Entry { at: login.at + 2, count: 4, ..login.clone() };
        let repeat = Entry { at: login.at + 2, ..login.clone() };
        for (helper, app) in [
            (vec![login.clone()], vec![interleaved.clone(), duplicate.clone(), repeat.clone()]),
            (vec![interleaved.clone(), duplicate.clone(), repeat.clone()], vec![login.clone()]),
        ] {
            let mut out = String::new();
            events(&json!({"events": {"helper": helper, "app": app}}), &mut out);
            let merged = Entry { count: 4, ..login.clone() };
            let expected = [merged, interleaved.clone(), repeat.clone()].iter()
                .map(format_entry).collect::<Vec<_>>();
            assert_eq!(out.lines().collect::<Vec<_>>(), expected);
        }

        let same_second = Entry { count: 3, ..login.clone() };
        let mut out = String::new();
        events(&json!({"events": {"helper": [login], "app": [same_second]}}), &mut out);
        assert_eq!(out.lines().collect::<Vec<_>>(), [format_entry(&same_second)]);
    }

    #[test]
    fn events_match_older_duplicates_before_their_window_closes() {
        use crate::event_history::{format_entry, Entry};

        let first = login_event();
        let second = Entry { at: first.at + 1, ..first.clone() };
        let first_app = Entry { at: first.at + 2, count: 2, ..first.clone() };
        let second_app = Entry { at: first.at + 3, count: 3, ..first.clone() };
        let mut out = String::new();
        events(&json!({"events": {"helper": [first, second], "app": [first_app, second_app]}}), &mut out);
        let expected = [
            format_entry(&Entry { count: 2, ..first }),
            format_entry(&Entry { count: 3, ..second }),
        ];
        assert_eq!(out.lines().collect::<Vec<_>>(), expected);
    }

    #[test]
    fn events_preserve_unmatched_rows() {
        use crate::event_history::{format_entry, Code, Detail, Entry};

        let login = login_event();
        for other in [
            Entry { at: login.at + 3, ..login.clone() },
            Entry { attempt: Some(8), ..login.clone() },
            Entry { code: Code::RelayReady, ..login.clone() },
            Entry { detail: Some(Detail::Panel), ..login.clone() },
            Entry { index: Some(0), ..login.clone() },
        ] {
            let mut out = String::new();
            events(&json!({"events": {"helper": [login], "app": [other]}}), &mut out);
            assert_eq!(out.lines().collect::<Vec<_>>(), [format_entry(&login), format_entry(&other)]);
        }

        let independent = Entry { attempt: None, ..login.clone() };
        let mut out = String::new();
        events(&json!({"events": {"helper": [login, login, independent], "app": [independent]}}), &mut out);
        let expected = [&login, &login, &independent, &independent].map(format_entry);
        assert_eq!(out.lines().collect::<Vec<_>>(), expected);
    }

    #[test]
    fn malformed_inputs_never_produce_a_report() {
        for invalid in ["", "null", "[]", "{bad", &" ".repeat(MAX_INPUT_BYTES + 1)] {
            assert!(report(invalid).is_none());
        }
        let empty = report("{}").unwrap();
        for section in SECTIONS {
            assert!(empty.contains(&format!("[{}]", section.id)));
        }
        assert!(empty.contains("导出时未体检"));
    }

    #[test]
    fn numeric_metadata_is_bounded_and_canonical() {
        assert_eq!(version(&json!("000.02.007")), "0.2.7");
        for raw in [
            "203.0.113.73",
            "7.0.1-RAW_CANARY",
            "+1.2.3",
            "65536.1.2",
            "1.2.",
        ] {
            assert_eq!(version(&json!(raw)), NOT_REPORTED);
        }
        for raw in [json!("900"), json!(-1), json!(315_576_001), Value::Null] {
            assert_eq!(seconds(&raw), None);
        }
        assert_eq!(seconds(&json!(0.375)), Some(0.375));
        assert_eq!(seconds(&json!(MAX_SECONDS)), Some(MAX_SECONDS));
        assert_eq!(count(&json!(MAX_COUNT + 1)), UNKNOWN);
        assert_eq!(count(&json!("7 RAW_CANARY")), UNKNOWN);
        assert_eq!(timestamp(&json!(0)).unwrap(), "1970-01-01 00:00");
        assert_eq!(timestamp(&json!(253_402_300_800_i64)), None);
        let text = report(&json!({"connection": {"seconds": 119.99}}).to_string()).unwrap();
        assert!(text.contains("本次连接时长：1 分钟"));
    }

    #[test]
    fn certificate_validity_buckets_include_boundary_days() {
        for (selected, days, expected) in [
            (false, 0.0, "未选"),
            (true, -0.5, "已过期"),
            (true, 0.0, "已过期"),
            (true, 0.01, "少于 7 天"),
            (true, 6.99, "少于 7 天"),
            (true, 7.0, "7–30 天"),
            (true, 30.0, "7–30 天"),
            (true, 30.01, "超过 30 天"),
        ] {
            let mut text = String::new();
            certificate(
                &json!({"certificate": {"selected": selected, "daysRemaining": days}}),
                &mut text,
            );
            assert!(text.contains(expected), "{text}");
        }
    }

    #[test]
    fn dns_uses_fixed_labels_and_does_not_mix_proxy_revisions() {
        let mut data = json!({
            "proxies": [{"key": "saved", "activeIndex": 0, "dns": {"doh": true, "backup": true, "fallback": "custom"}}],
            "splitStatus": {"dnsHealth": [{
                "route": "proxy:0", "proxyKey": "old", "protocol": "doh", "using": "backup",
                "allFailing": true, "lastError": "certificate", "primaryOk": 0, "primaryFail": 2,
                "backupOk": 0, "backupFail": 1, "fallbackUsed": 7
            }]}
        });
        let mut text = String::new();
        dns(&data, &mut text);
        assert!(text.contains("自定义DoH，备用：是，回落：指定 DNS；运行状态未提供"));
        data["splitStatus"]["dnsHealth"][0]["proxyKey"] = json!("saved");
        for (error, label) in [
            (Value::Null, "无"),
            (json!("timeout"), "超时"),
            (json!("certificate"), "证书错误"),
            (json!("connectionRefused"), "连接被拒"),
            (json!("invalidReply"), "无效应答"),
            (json!("serverFailure"), "服务器故障"),
            (json!("RAW_CANARY"), "未知"),
        ] {
            data["splitStatus"]["dnsHealth"][0]["lastError"] = error;
            text.clear();
            dns(&data, &mut text);
            assert!(text.contains(&format!("当前：备用，近期全失败：是，最近错误：{label}")));
            assert!(text.contains("首选成功/失败：0/2，备用成功/失败：0/1，回落：7 次"));
            assert!(!text.contains("RAW_CANARY"));
        }
    }

    #[test]
    fn checkup_exports_supported_ids_and_verdicts_only() {
        let data = json!({"checkup": [
            {"id":"dns.custom","passed":true,"detail":"CHECK_CANARY"},
            {"id":"dns.custom","passed":true,"warning":true},
            {"id":"egress.state","passed":false,"informational":true},
            {"id":"proxy.health","passed":false},
            {"id":"proxy.dns","passed":false},
            {"id":"dns.system_routing","passed":false},
            {"id":"dns.lan_overlap","passed":false},
            {"id":"dns.UNKNOWN_CANARY","item":"pf 已开启","passed":true},
            {"item":"默认路由指向隧道","passed":true},
        ]});
        let mut text = String::new();
        checkup(&data, &mut text);
        assert_eq!(text, "- dns.custom：通过\n- dns.custom：留意\n- egress.state：信息\n- proxy.health：失败\n- proxy.dns：失败\n- dns.system_routing：失败\n- dns.lan_overlap：失败\n- unknown：通过\n- connection.default_route：通过\n");
    }

    #[test]
    fn egress_shows_only_the_recent_ten_timestamped_records() {
        let records: Vec<_> = (1..=12).rev().map(|minute| json!({
            "started": 60 * minute, "ended": 30, "observed": [{"host": "BLOCK_CANARY.example"}]
        })).collect();
        let mut text = String::new();
        egress(&json!({"egressStatus": {"records": records}}), &mut text);
        assert_eq!(text.matches("尚未恢复，1 台服务器出口不对").count(), 10);
        assert!(text.contains("00:12"));
        assert!(!text.contains("00:02"));
        assert!(!text.contains("BLOCK_CANARY"));
    }

    #[test]
    fn route_ledger_renders_counts_only_and_rejects_unknown_fields() {
        let mut text = String::new();
        route_ledger(
            &json!({"route.ledger": {
                "ledgerPresent": true,
                "bootMatched": true,
                "tunnelRoute": true,
                "directRoutes": 4,
                "proxyRoutes": 2,
                "pendingCleanup": 1
            }}),
            &mut text,
        );
        assert_eq!(
            text,
            "开机标识匹配：是\n隧道默认路由：有\n直连路由条数：4\n代理路由条数：2\n待清理记录：1\n"
        );

        let mut empty = String::new();
        route_ledger(
            &json!({"route.ledger": {
                "ledgerPresent": false,
                "bootMatched": false,
                "tunnelRoute": false,
                "directRoutes": 0,
                "proxyRoutes": 0,
                "pendingCleanup": 0
            }}),
            &mut empty,
        );
        assert_eq!(empty, "无活跃台账\n");

        let mut tampered = String::new();
        route_ledger(
            &json!({"route.ledger": {
                "ledgerPresent": true,
                "bootMatched": true,
                "tunnelRoute": false,
                "directRoutes": 0,
                "proxyRoutes": 0,
                "pendingCleanup": 0,
                "gateway": "LEAK_CANARY"
            }}),
            &mut tampered,
        );
        assert_eq!(tampered, format!("{NOT_REPORTED}\n"));
        assert!(!tampered.contains("LEAK_CANARY"));
    }

    #[test]
    fn pre_protection_flows_renders_names_and_counts_only_without_addresses() {
        let mut out = String::new();
        pre_protection_flows(
            &json!({
                "status": "detected",
                "filterStateBefore": "empty",
                "userApps": ["Safari", "192.0.2.9", "bad/name"],
                "userFlowCount": 2,
                "systemProcesses": ["networkservicepr"],
                "systemFlowCount": 1
            }),
            &mut out,
        );
        assert!(out.contains("发现残留"), "out={out}");
        assert!(out.contains("Safari"), "out={out}");
        assert!(out.contains("networkservicepr"), "out={out}");
        assert!(!out.contains("192.0.2.9"), "IP must be rejected: {out}");
        assert!(!out.contains("bad/name"), "unsafe name must be rejected: {out}");
        assert_eq!(checkup_id(&json!("protection.pre_flows"), &Value::Null), "protection.pre_flows");
    }
}
