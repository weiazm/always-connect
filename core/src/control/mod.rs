//! The action table is the source for argv, wire validation, and help.
mod read_actions;
mod run;
#[cfg(target_os = "macos")]
mod socket;
mod write_actions;

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::ffi::{c_char, CStr, CString};

pub const MAX_MESSAGE: usize = 1024 * 1024;
const PROTOCOL: u32 = 1;

#[derive(Debug, Serialize)]
pub struct Arg {
    pub name: &'static str,
    pub kind: &'static str,
    pub required: bool,
    pub flag: Option<&'static str>,
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    pub values: &'static [&'static str],
}

impl Arg {
    pub const fn positional(name: &'static str, kind: &'static str, required: bool) -> Self {
        Self {
            name,
            kind,
            required,
            flag: None,
            values: &[],
        }
    }

    fn parse(&self, value: &str) -> Option<Value> {
        match self.kind {
            "bool" => match value {
                "on" | "true" => Some(json!(true)),
                "off" | "false" => Some(json!(false)),
                _ => None,
            },
            "int" => value.parse::<i64>().ok().map(Value::from),
            "path" | "string" | "enum" => Some(json!(value)),
            _ => None,
        }
        .filter(|value| self.accepts(value))
    }

    fn accepts(&self, value: &Value) -> bool {
        match self.kind {
            "bool" => value.is_boolean(),
            "int" => value.as_i64().is_some(),
            "path" | "string" => value
                .as_str()
                .is_some_and(|s| !s.is_empty() && !s.contains('\0')),
            "enum" => value.as_str().is_some_and(|s| self.values.contains(&s)),
            _ => false,
        }
    }

    fn is_switch(&self) -> bool {
        self.kind == "bool" && !self.required && self.flag.is_some()
    }

    fn usage(&self) -> String {
        if let Some(flag) = self.flag.filter(|_| self.is_switch()) {
            return format!("[{flag}]");
        }
        let value = match self.kind {
            "bool" => "on|off".into(),
            "enum" => self.values.join("|"),
            _ => self.name.to_owned(),
        };
        let text = match self.flag {
            Some(flag) => format!("{flag} <{value}>"),
            None => format!("<{value}>"),
        };
        if self.required {
            text
        } else {
            format!("[{text}]")
        }
    }
}

#[derive(Debug, Serialize)]
pub struct Action {
    pub id: &'static str,
    pub cli: &'static [&'static str],
    pub args: &'static [Arg],
    pub kind: &'static str,
    pub human: &'static str,
    pub feature: &'static str,
    pub summary: &'static str,
}

impl Action {
    pub const fn read(
        id: &'static str,
        cli: &'static [&'static str],
        args: &'static [Arg],
        feature: &'static str,
        summary: &'static str,
    ) -> Self {
        Self {
            id,
            cli,
            args,
            kind: "read",
            human: "none",
            feature,
            summary,
        }
    }

    fn usage(&self) -> String {
        if self.id == RUN.id {
            return run::USAGE.into();
        }
        self.cli
            .iter()
            .map(|s| (*s).to_owned())
            .chain(self.args.iter().map(Arg::usage))
            .collect::<Vec<_>>()
            .join(" ")
    }

    fn validate(&self, args: &Map<String, Value>) -> Result<(), Error> {
        for (key, value) in args {
            let Some(arg) = self.args.iter().find(|arg| arg.name == key) else {
                return Err(Error::usage(format!("不认识参数 {key}")));
            };
            if !arg.accepts(value) {
                return Err(Error::usage(format!(
                    "参数格式错误，请使用 {}",
                    arg.usage()
                )));
            }
        }
        for arg in self.args.iter().filter(|arg| arg.required) {
            if !args.contains_key(arg.name) {
                return Err(Error::usage(format!("缺少参数 {}", arg.usage())));
            }
        }
        if self.id == "wait"
            && !args["timeout"]
                .as_i64()
                .is_some_and(|n| (0..=86400).contains(&n))
        {
            return Err(Error::usage("等待时间须为 0 到 86400 秒"));
        }
        if self.id == RUN.id {
            let valid_timeout = args
                .get("timeout")
                .map_or(true, |v| v.as_i64().is_some_and(|n| (1..=115).contains(&n)));
            match args.get("operation").and_then(Value::as_str) {
                Some("arm")
                    if !args.contains_key("timeout")
                        && args
                            .get("deadline")
                            .and_then(Value::as_i64)
                            .is_some_and(|n| n > 0) => {}
                Some("disarm")
                    if !args.contains_key("deadline") && !args.contains_key("timeout") => {}
                Some("recover") if !args.contains_key("deadline") && valid_timeout => {}
                _ => return Err(Error::usage("无效的断网兜底请求")),
            }
        }
        Ok(())
    }
}

const RUN: Action = Action {
    id: "run",
    cli: &["run"],
    args: &[
        Arg {
            name: "operation",
            kind: "enum",
            required: true,
            flag: None,
            values: &["arm", "disarm", "recover"],
        },
        Arg::positional("deadline", "int", false),
        Arg::positional("timeout", "int", false),
    ],
    kind: "write",
    human: "none",
    feature: "cli-control",
    summary: "运行测试并恢复设置与网络",
};

fn actions() -> impl Iterator<Item = &'static Action> {
    read_actions::ACTIONS
        .iter()
        .chain(write_actions::ACTIONS)
        .chain(std::iter::once(&RUN))
}

#[derive(Debug, Serialize)]
struct Error {
    code: &'static str,
    message: String,
}

impl Error {
    fn usage(message: impl Into<String>) -> Self {
        Self {
            code: "usage",
            message: message.into(),
        }
    }

    fn unknown() -> Self {
        Self {
            code: "unknown_action",
            message: "不认识该动作，可用 --help 查看命令".into(),
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Request {
    v: u32,
    action: String,
    args: Map<String, Value>,
}

fn parse_argv(argv: &[String]) -> Result<Request, Error> {
    let action = actions()
        .filter(|action| {
            action.id != RUN.id
                && (argv.first().is_some_and(|word| word == action.id)
                    || argv.starts_with(
                        &action
                            .cli
                            .iter()
                            .map(|s| (*s).to_owned())
                            .collect::<Vec<_>>(),
                    ))
        })
        .max_by_key(|action| action.cli.len())
        .ok_or_else(Error::unknown)?;
    let prefix = if argv[0] == action.id {
        1
    } else {
        action.cli.len()
    };
    let mut positional = action.args.iter().filter(|arg| arg.flag.is_none());
    let mut args = Map::new();
    let mut rest = argv[prefix..].iter();
    let mut flags = true;
    while let Some(word) = rest.next() {
        if flags && word == "--" {
            flags = false;
            continue;
        }
        let (arg, value) = if flags && word.starts_with("--") {
            let (flag, inline) = word
                .split_once('=')
                .map_or((word.as_str(), None), |(f, v)| (f, Some(v)));
            let arg = action
                .args
                .iter()
                .find(|arg| arg.flag == Some(flag))
                .ok_or_else(|| Error::usage(format!("不认识选项 {flag}")))?;
            let value = inline
                .or_else(|| {
                    if arg.is_switch() {
                        Some("true")
                    } else {
                        rest.next().map(String::as_str)
                    }
                })
                .ok_or_else(|| Error::usage(format!("缺少参数 {}", arg.usage())))?;
            (arg, value)
        } else {
            let arg = positional
                .next()
                .ok_or_else(|| Error::usage(format!("用法：{}", action.usage())))?;
            (arg, word.as_str())
        };
        let value = arg
            .parse(value)
            .ok_or_else(|| Error::usage(format!("参数格式错误，请使用 {}", arg.usage())))?;
        if args.insert(arg.name.into(), value).is_some() {
            return Err(Error::usage(format!("参数 {} 重复", arg.name)));
        }
    }
    action.validate(&args)?;
    Ok(Request {
        v: PROTOCOL,
        action: action.id.into(),
        args,
    })
}

fn validate_wire(input: &str) -> Result<(&'static Action, Request), Error> {
    let bad_json = || Error::usage("请求须为一行 JSON");
    if input.len() > MAX_MESSAGE || input.contains('\n') {
        return Err(bad_json());
    }
    let request: Request = serde_json::from_str(input).map_err(|_| bad_json())?;
    if request.v != PROTOCOL {
        return Err(Error::usage("控制协议版本不兼容"));
    }
    let action = actions()
        .find(|action| action.id == request.action)
        .ok_or_else(Error::unknown)?;
    action.validate(&request.args)?;
    Ok((action, request))
}

fn action_help(values: &[Value]) -> String {
    values
        .iter()
        .filter_map(|value| {
            let usage = value["usage"].as_str()?;
            let summary = value["summary"].as_str()?;
            Some(format!("  {usage}\n      {summary}"))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn action_catalog() -> Vec<Value> {
    actions()
        .map(|action| {
            let mut value = json!(action);
            value["usage"] = json!(action.usage());
            if action.id == RUN.id {
                value["args"] = json!(run::CLI_ARGS);
            }
            value
        })
        .collect()
}

fn render(action: &str, value: &Value, json_mode: bool) -> String {
    if json_mode {
        if action == "status" && value["ok"] == true {
            return value["result"].to_string();
        }
        return value.to_string();
    }
    if let Some(message) = value["error"]["message"].as_str() {
        return message.into();
    }
    if action == "actions" {
        return action_help(
            value["result"]["actions"]
                .as_array()
                .map_or(&[], Vec::as_slice),
        );
    }
    if action == "version" {
        return value["result"]["version"]
            .as_str()
            .unwrap_or("未知版本")
            .into();
    }
    if action == "app.update.check" {
        let result = &value["result"];
        if let Some(message) = result["message"].as_str() {
            return message.into();
        }
        if let Some(version) = result["version"].as_str() {
            let mut lines = Vec::new();
            let pre = if result["prerelease"] == true { "（预发布）" } else { "" };
            lines.push(format!("有新版本 {version}{pre}"));
            let groups = result["groups"].as_array().map_or(&[][..], Vec::as_slice);
            if !groups.is_empty() {
                let version_count = result["version_count"].as_u64().unwrap_or(1);
                let truncated = result["truncated"] == true;
                let multi = version_count > 1 || truncated;
                if multi {
                    if !truncated {
                        if let Some(from) = result["from_version"].as_str() {
                            lines.push(format!("包含 {from}～{version} 共 {version_count} 个版本的改动"));
                        }
                    } else {
                        lines.push("包含多个版本的改动".into());
                    }
                }
                for group in groups {
                    if multi {
                        if let Some(gv) = group["version"].as_str() {
                            lines.push(gv.into());
                        }
                    }
                    let items = group["items"].as_array().map_or(&[][..], Vec::as_slice);
                    for item in items {
                        if let Some(text) = item.as_str() {
                            lines.push(format!("  - {text}"));
                        }
                    }
                    let total = group["total"].as_u64().unwrap_or(items.len() as u64);
                    if total > items.len() as u64 {
                        lines.push(format!("  另有 {} 项见发布页", total - items.len() as u64));
                    }
                }
                if truncated {
                    lines.push("更早的改动见发布页".into());
                } else {
                    let older = result["older_versions"].as_u64().unwrap_or(0);
                    if older > 0 {
                        lines.push(format!("更早的 {older} 个版本见发布页"));
                    }
                }
            }
            return lines.join("\n");
        }
    }
    if matches!(action, "diag.snapshot" | "diag.incidents" | "logs") {
        let result = &value["result"];
        if let Some(text) = result["text"].as_str() { return text.into(); }
        if let Some(lines) = result["lines"].as_array() {
            return lines.iter().filter_map(Value::as_str).collect::<Vec<_>>().join("\n");
        }
        if let Some(incidents) = result["incidents"].as_array() {
            return incidents.iter().map(|item| format!("{} {} {}",
                item["id"].as_str().unwrap_or("-"),
                crate::relay_log::stamp(item["at"].as_u64().unwrap_or(0)),
                item["reason"].as_str().unwrap_or("-"))).collect::<Vec<_>>().join("\n");
        }
        return serde_json::to_string_pretty(result).unwrap_or_default();
    }
    if action == "traffic" {
        if let Some(rows) = value["result"]["rows"].as_array() {
            if rows.is_empty() {
                return "当前没有匹配的连接".into();
            }
            return rows
                .iter()
                .map(|row| {
                    let via = match row["via"].as_str() {
                        Some("vpn") => "VPN",
                        Some("proxy") => "代理",
                        Some("direct") => "直连",
                        Some("local") => "本机",
                        other => other.unwrap_or("-"),
                    };
                    let process = row["process"].as_str().unwrap_or("-");
                    let address = row["address"].as_str().unwrap_or("-");
                    let proto = row["protocol"].as_str().unwrap_or("-");
                    let count = row["count"].as_u64().unwrap_or(1);
                    let down = row["down_bps"].as_u64().unwrap_or(0);
                    let up = row["up_bps"].as_u64().unwrap_or(0);
                    let reason = row["reason"].as_str().unwrap_or("");
                    let via = match row["proxy_name"].as_str() {
                        Some(name) if row["via"] == "proxy" => format!("{via}「{name}」"),
                        _ => via.to_owned(),
                    };
                    if reason.is_empty() {
                        format!("{via}\t{process}\t{address}\t{proto}\t×{count}\t↓{down} ↑{up}")
                    } else {
                        format!("{via}\t{process}\t{address}\t{proto}\t×{count}\t↓{down} ↑{up}\t({reason})")
                    }
                })
                .collect::<Vec<_>>()
                .join("\n");
        }
    }
    if let Some(status) = value
        .get("status")
        .or_else(|| matches!(action, "status" | "wait").then(|| &value["result"]))
    {
        let pause_reason = status["connection"]["pause_reason"].as_str();
        let state = match status["connection"]["state"].as_str() {
            Some("connected") => "已连接",
            Some("disconnecting") => "正在断开",
            Some("disconnected") => "已断开",
            Some("connecting") => "连接中",
            Some("authenticating") => "正在登录",
            Some("awaiting_approval") => "等手机确认",
            Some("reconnecting") if pause_reason == Some("no_network") => "等待网络恢复（暂停重连）",
            Some("reconnecting") => "正在重连",
            Some("certificate_rejected") => "证书校验失败",
            _ => "连接状态未知",
        };
        let holding = if status["drop_protection"]["holding"] == true {
            if status["drop_protection"]["confirmed"] == false {
                " · 正在确认断线保护"
            } else {
                " · 网络已拦截"
            }
        } else {
            ""
        };
        let waiting = match status["waiting"].as_str() {
            Some("phone") if state != "等手机确认" => " · 等手机确认",
            Some("code") => " · 等输入验证码",
            Some("admin") => " · 等管理员授权",
            Some("keychain") => " · 等钥匙串授权",
            _ => "",
        };
        // Logged in, or the proxies on, and no site answers (§134.5).
        let cut_off = if status["network"] == "down" { " · 上不了网" } else { "" };
        return format!("Cisco · {state}{cut_off}{holding}{waiting}");
    }
    if let Some(path) = value["result"]["path"].as_str() {
        return format!("已导出到 {path:?}");
    }
    if let Some(config) = value["result"]["toml"].as_str() {
        return config.trim_end().into();
    }
    serde_json::to_string_pretty(&value["result"]).unwrap_or_default()
}

/// Wait predicates use the same snapshot as status/watch. In particular,
/// disconnected and a known direct path are different while protection holds.
fn matches_wait(status: &Value, until: &str) -> bool {
    let state = status["connection"]["state"].as_str();
    let holding = status["drop_protection"]["holding"].as_bool();
    match until {
        "connected" => state == Some("connected"),
        "disconnected" => state == Some("disconnected"),
        "holding" => holding == Some(true),
        "direct" => state == Some("disconnected") && holding == Some(false),
        _ => false,
    }
}

fn config_value(text: &str, key: &str) -> Option<Value> {
    let config = toml::Value::Table(text.parse::<toml::Table>().ok()?);
    let mut node = &config;
    for segment in key.split('.') {
        node = if let Some(list) = node.as_array() {
            list.get(segment.parse::<usize>().ok()?)?
        } else {
            node.get(segment)?
        };
    }
    serde_json::to_value(node).ok()
}

fn input<'a>(ptr: *const c_char) -> Option<&'a str> {
    if ptr.is_null() {
        return None;
    }
    // The FFI caller keeps the NUL-terminated buffer alive for this call.
    unsafe { CStr::from_ptr(ptr) }.to_str().ok()
}

fn output(text: impl Into<Vec<u8>>) -> *mut c_char {
    CString::new(text).map_or(std::ptr::null_mut(), CString::into_raw)
}

#[no_mangle]
pub extern "C" fn ac_control_actions_json() -> *mut c_char {
    output(json!(action_catalog()).to_string())
}

#[no_mangle]
pub extern "C" fn ac_control_parse_argv(argv_json: *const c_char) -> *mut c_char {
    let parsed = input(argv_json)
        .and_then(|text| serde_json::from_str::<Vec<String>>(text).ok())
        .ok_or_else(|| Error::usage("无法读取命令参数"))
        .and_then(|argv| parse_argv(&argv));
    output(
        match parsed {
            Ok(request) => json!(request),
            Err(error) => json!({ "error": error }),
        }
        .to_string(),
    )
}

#[no_mangle]
pub extern "C" fn ac_control_validate(request: *const c_char) -> *mut c_char {
    output(
        match validate_wire(input(request).unwrap_or_default()) {
            Ok((action, request)) => {
                json!({ "kind": action.kind, "action": request.action, "args": request.args })
            }
            Err(error) => json!({ "error": error }),
        }
        .to_string(),
    )
}

#[no_mangle]
pub extern "C" fn ac_control_render(
    action: *const c_char,
    response_json: *const c_char,
    json_mode: u32,
) -> *mut c_char {
    let Some(response) = input(response_json).and_then(|text| serde_json::from_str(text).ok())
    else {
        return std::ptr::null_mut();
    };
    output(render(
        input(action).unwrap_or_default(),
        &response,
        json_mode != 0,
    ))
}

#[no_mangle]
pub extern "C" fn ac_control_wait_matches(status: *const c_char, until: *const c_char) -> u32 {
    let status = input(status).and_then(|text| serde_json::from_str(text).ok());
    u32::from(status.is_some_and(|status| matches_wait(&status, input(until).unwrap_or_default())))
}

/// Status uses the same allowlists as the diagnostic report.
#[no_mangle]
pub extern "C" fn ac_control_status_label(kind: *const c_char, text: *const c_char) -> *mut c_char {
    let text = input(text).unwrap_or_default();
    match input(kind) {
        Some("version") => output(crate::diagnostics::version(&Value::from(text))),
        Some("detail") => output(crate::diagnostics::detail(&Value::from(text)).into_owned()),
        Some("own_login_failure") => crate::oc_engine::login_failure_detail(text)
            .map(output)
            .or_else(|| crate::app_notice::is_expired_client_cert_notice(text).then(|| output(text)))
            .unwrap_or(std::ptr::null_mut()),
        Some("egress_path") => {
            use crate::egress_control::EgressPath;
            let label = match EgressPath::parse(text) {
                Some(EgressPath::Cisco) => "Cisco".to_owned(),
                Some(EgressPath::Local) => "本地网络".to_owned(),
                Some(EgressPath::Proxy(index)) if index < usize::MAX => format!("代理 #{}", index + 1),
                _ => return std::ptr::null_mut(),
            };
            output(label)
        }
        _ => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "C" fn ac_control_checkup_id(id: *const c_char) -> *mut c_char {
    let id = Value::from(input(id).unwrap_or_default());
    output(crate::diagnostics::checkup_id(&id, &Value::Null))
}

#[no_mangle]
pub extern "C" fn ac_control_config_value(text: *const c_char, key: *const c_char) -> *mut c_char {
    match input(text)
        .zip(input(key))
        .and_then(|(text, key)| config_value(text, key))
    {
        Some(value) => output(json!({ "value": value }).to_string()),
        None => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "C" fn ac_control_max_message() -> u32 {
    MAX_MESSAGE as u32
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn argv(words: &[&str]) -> Result<Request, Error> {
        parse_argv(&words.iter().map(|word| (*word).into()).collect::<Vec<_>>())
    }

    #[test]
    fn catalog_matches_checked_in_baseline() {
        let mut ids = HashSet::new();
        let mut commands = HashSet::new();
        let mut lines = Vec::new();
        for action in actions() {
            assert!(ids.insert(action.id), "重复的动作 id {}", action.id);
            assert!(commands.insert(action.cli), "重复的命令 {:?}", action.cli);
            lines.push(format!(
                "{}\t{}\t{}\t{}\t{}\n",
                action.id,
                action.kind,
                action.human,
                action.feature,
                action.usage()
            ));
        }
        lines.sort();
        let baseline =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../docs/cli-actions.txt");
        if std::env::var("UPDATE_CLI_ACTIONS").as_deref() == Ok("1") {
            std::fs::write(&baseline, lines.concat()).unwrap();
        }
        assert_eq!(std::fs::read_to_string(baseline).unwrap(), lines.concat());
    }

    #[test]
    fn argv_and_wire_share_schema() {
        let request = argv(&["wait", "--timeout=2", "--until", "holding"]).unwrap();
        assert_eq!(request.args["timeout"], 2);
        assert_eq!(
            validate_wire(&json!(request).to_string()).unwrap().0.id,
            "wait"
        );
        assert_eq!(argv(&["split.status"]).unwrap().action, "split.status");
        assert_eq!(
            argv(&["config", "export", "--", "--path"]).unwrap().args["path"],
            "--path"
        );
        assert_eq!(
            argv(&["wait", "--until", "direct", "--timeout", "-1"])
                .unwrap_err()
                .code,
            "usage"
        );
        assert_eq!(
            argv(&["wait", "--until", "direct", "--until", "holding"])
                .unwrap_err()
                .code,
            "usage"
        );
        assert_eq!(argv(&["bogus"]).unwrap_err().code, "unknown_action");
        assert_eq!(
            validate_wire(r#"{"v":2,"action":"status","args":{}}"#)
                .unwrap_err()
                .code,
            "usage"
        );
        assert_eq!(
            validate_wire(r#"{"v":1,"action":"wait","args":{"until":"direct","timeout":"2"}}"#)
                .unwrap_err()
                .code,
            "usage"
        );
        assert_eq!(
            validate_wire(r#"{"v":1,"action":"status","args":{"extra":false}}"#)
                .unwrap_err()
                .code,
            "usage"
        );
        assert!(validate_wire(&" ".repeat(MAX_MESSAGE + 1)).is_err());
    }

    #[test]
    fn snapshot_switch_does_not_consume_the_file_path() {
        let with_path_last = argv(&["config", "export", "--snapshot", "off"]).unwrap();
        assert_eq!(with_path_last.args["path"], "off");
        assert_eq!(with_path_last.args["snapshot"], true);
        let with_path_first = argv(&["config", "export", "settings.json", "--snapshot"]).unwrap();
        assert_eq!(
            validate_wire(&json!(with_path_first).to_string())
                .unwrap()
                .1
                .args["snapshot"],
            true
        );
        assert_eq!(
            argv(&["config", "export", "settings.toml", "--snapshot=false"])
                .unwrap()
                .args["snapshot"],
            false
        );
        assert!(argv(&["config", "export", "--snapshot"]).is_err());
        assert!(argv(&[
            "config",
            "export",
            "settings.json",
            "--snapshot",
            "--snapshot"
        ])
        .is_err());
        assert!(validate_wire(
            r#"{"v":1,"action":"config.export","args":{"path":"/tmp/file","snapshot":"true"}}"#
        )
        .is_err());
    }

    #[test]
    fn status_rendering_and_wait_use_the_same_fields() {
        let status = json!({"connection":{"engine":"own","state":"disconnected"},"drop_protection":{"holding":true}});
        assert!(matches_wait(&status, "holding"));
        assert!(matches_wait(&status, "disconnected"));
        assert!(!matches_wait(&status, "direct"));
        let disconnecting = json!({"connection":{"engine":"own","state":"disconnecting"},"drop_protection":{"holding":false}});
        assert!(!matches_wait(&disconnecting, "disconnected"));
        assert!(!matches_wait(&disconnecting, "direct"));
        assert_eq!(
            render("status", &json!({"ok":true,"result":disconnecting}), false),
            "Cisco · 正在断开"
        );
        let response = json!({"ok":true,"result":status});
        assert_eq!(
            render("status", &response, false),
            "Cisco · 已断开 · 网络已拦截"
        );
        let unconfirmed = json!({"connection":{"engine":"own","state":"reconnecting"},"drop_protection":{"on":true,"holding":true,"confirmed":false}});
        assert!(matches_wait(&unconfirmed, "holding"));
        assert!(!matches_wait(&unconfirmed, "direct"));
        assert_eq!(
            render("status", &json!({"ok":true,"result":unconfirmed}), false),
            "Cisco · 正在重连 · 正在确认断线保护"
        );
        let cut_off = json!({"ok":true,"result":{"connection":{"state":"connected"},"network":"down"}});
        assert_eq!(render("status", &cut_off, false), "Cisco · 已连接 · 上不了网");
        assert_eq!(
            render("status", &response, true),
            response["result"].to_string()
        );
        assert!(render(
            "actions",
            &json!({"result":{"actions":action_catalog()}}),
            false
        )
        .contains("config export <path> [--snapshot]"));
    }

    #[test]
    fn egress_path_labels_use_only_route_type_and_index() {
        let kind = CString::new("egress_path").unwrap();
        let label = |path: &str| {
            let path = CString::new(path).unwrap();
            let result = ac_control_status_label(kind.as_ptr(), path.as_ptr());
            let text = input(result).map(str::to_owned);
            if !result.is_null() {
                crate::ffi::ac_string_free(result);
            }
            text
        };
        assert_eq!(label("proxy:0").as_deref(), Some("代理 #1"));
        assert_eq!(label("proxy:2").as_deref(), Some("代理 #3"));
        assert_eq!(label("cisco").as_deref(), Some("Cisco"));
        assert_eq!(label("local").as_deref(), Some("本地网络"));
        assert_eq!(label("proxy:vm-private.example"), None);
        assert_eq!(label(&format!("proxy:{}", usize::MAX)), None);
    }

    #[test]
    fn checkup_returns_only_known_ids() {
        let label = |id: &str| {
            let id = CString::new(id).unwrap();
            let result = ac_control_checkup_id(id.as_ptr());
            let text = input(result).unwrap().to_owned();
            crate::ffi::ac_string_free(result);
            text
        };
        assert_eq!(label("dns.custom"), "dns.custom");
        assert_eq!(label("unknown-label.example"), "unknown");
    }

    #[test]
    fn config_get_uses_share_keys() {
        let text = "[general]\ndrop_protection = true\n[[proxy]]\nname = 'Example'\n";
        assert_eq!(
            config_value(text, "general.drop_protection"),
            Some(json!(true))
        );
        assert_eq!(config_value(text, "proxy.0.name"), Some(json!("Example")));
        assert_eq!(config_value(text, "proxy.3"), None);
    }

    #[test]
    fn offline_pause_and_traffic_render_plain_text() {
        assert_eq!(
            render(
                "status",
                &json!({"result": {
                    "connection": {"engine": "own", "state": "reconnecting", "pause_reason": "no_network"},
                    "drop_protection": {"holding": true},
                    "waiting": null
                }}),
                false
            ),
            "Cisco · 等待网络恢复（暂停重连） · 网络已拦截"
        );
        assert_eq!(
            render(
                "status",
                &json!({"result": {
                    "connection": {"engine": "own", "state": "reconnecting", "pause_reason": null},
                    "drop_protection": {"holding": true},
                    "waiting": null
                }}),
                false
            ),
            "Cisco · 正在重连 · 网络已拦截"
        );
        assert_eq!(
            render(
                "status",
                &json!({"result": {
                    "connection": {"engine": "own", "state": "connecting", "pause_reason": null},
                    "drop_protection": {"holding": true},
                    "waiting": "code"
                }}),
                false
            ),
            "Cisco · 连接中 · 网络已拦截 · 等输入验证码"
        );
        let req = argv(&["traffic", "--via", "proxy", "--query", "example"]).unwrap();
        assert_eq!(req.action, "traffic");
        assert_eq!(req.args["via"], "proxy");
        assert_eq!(req.args["query"], "example");
        assert_eq!(
            argv(&["traffic", "--via", "bogus"]).unwrap_err().code,
            "usage"
        );
        assert_eq!(
            render("traffic", &json!({"result": {"rows": []}}), false),
            "当前没有匹配的连接"
        );
        assert!(render(
            "traffic",
            &json!({"result": {"rows": [{
                "via": "proxy",
                "process": "curl",
                "address": "example.com (198.19.0.1)",
                "protocol": "HTTPS (TCP 443)",
                "count": 2,
                "down_bps": 120,
                "up_bps": 40,
                "reason": "命中代理规则",
                "proxy_name": "Example Proxy"
            }]}}),
            false
        )
        .contains("代理「Example Proxy」\tcurl\texample.com (198.19.0.1)\tHTTPS (TCP 443)\t×2\t↓120 ↑40\t(命中代理规则)"));
    }

    #[test]
    fn app_update_check_renders_single_multi_and_messages() {
        assert_eq!(
            render("app.update.check", &json!({"result": {"message": "已是最新版本"}}), false),
            "已是最新版本"
        );
        let single = render(
            "app.update.check",
            &json!({"result": {
                "version": "0.7.35",
                "prerelease": false,
                "version_count": 1,
                "truncated": false,
                "groups": [{"version": "0.7.35", "items": ["双网卡更稳", "断开更快"], "total": 6}],
                "older_versions": 0
            }}),
            false,
        );
        assert!(single.contains("有新版本 0.7.35"));
        assert!(single.contains("  - 双网卡更稳"));
        assert!(single.contains("另有 4 项见发布页"));
        assert!(!single.contains("包含 "));

        let multi = render(
            "app.update.check",
            &json!({"result": {
                "version": "0.7.38",
                "prerelease": false,
                "version_count": 5,
                "from_version": "0.7.34",
                "truncated": false,
                "groups": [
                    {"version": "0.7.38", "items": ["新特性 A"], "total": 1},
                    {"version": "0.7.37", "items": ["修复 B"], "total": 1}
                ],
                "older_versions": 2
            }}),
            false,
        );
        assert!(multi.contains("包含 0.7.34～0.7.38 共 5 个版本的改动"));
        assert!(multi.contains("0.7.38\n  - 新特性 A"));
        assert!(multi.contains("更早的 2 个版本见发布页"));

        let truncated = render(
            "app.update.check",
            &json!({"result": {
                "version": "0.7.38",
                "prerelease": false,
                "version_count": 3,
                "truncated": true,
                "groups": [{"version": "0.7.38", "items": ["新特性 A"], "total": 1}],
                "older_versions": 0
            }}),
            false,
        );
        assert!(truncated.contains("包含多个版本的改动"));
        assert!(truncated.contains("更早的改动见发布页"));
    }

    #[test]
    fn boundary_input_cli_and_wire_edges() {
        // 1. Oversized wire message (> MAX_MESSAGE = 1 MiB) rejected.
        let huge_val = "x".repeat(MAX_MESSAGE + 64);
        let huge_wire = format!(r#"{{"v":{PROTOCOL},"action":"server.select","args":{{"name":"{huge_val}"}}}}"#);
        assert!(validate_wire(&huge_wire).is_err(), ">1 MiB wire message must be rejected");

        // 2. Raw newline in wire frame rejected.
        let multiline_wire = format!(
            "{{\"v\":{PROTOCOL},\"action\":\"status\",\"args\":{{}}}}\n{{\"v\":{PROTOCOL},\"action\":\"disconnect\",\"args\":{{}}}}"
        );
        assert!(validate_wire(&multiline_wire).is_err(), "multi-line wire frame must be rejected");

        // 3. Embedded NUL byte (\0 / \u0000) in string and path args rejected.
        let nul_wire = format!(r#"{{"v":{PROTOCOL},"action":"server.select","args":{{"name":"vpn\u0000evil"}}}}"#);
        assert!(validate_wire(&nul_wire).is_err(), "JSON \\u0000 in string arg must be rejected");
        let nul_path = format!(r#"{{"v":{PROTOCOL},"action":"config.import","args":{{"path":"/tmp/a\u0000b.toml"}}}}"#);
        assert!(validate_wire(&nul_path).is_err(), "JSON \\u0000 in path arg must be rejected");

        // 4. Deeply nested JSON (200 levels) hits recursion limit cleanly without stack overflow.
        let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
        assert!(validate_wire(&deep).is_err(), "deeply nested JSON must be rejected safely");

        // 5. CLI args with huge valid value (64KB), newline, quotes, CJK, and emoji serialize to valid single-line JSON.
        let big_64k = "a".repeat(65_536);
        let req = parse_argv(&["server.select".into(), big_64k.clone()])
            .expect("64KB single arg under 1 MiB parses");
        assert_eq!(req.args["name"].as_str(), Some(big_64k.as_str()));

        let with_nl = "line1\nline2\r\n\"中文\"🔑";
        let req_nl = parse_argv(&["server.select".into(), with_nl.into()])
            .expect("CLI arg with newline is JSON-escaped on wire");
        let wire = serde_json::to_string(&req_nl).unwrap();
        assert!(!wire.contains('\n') && !wire.contains('\r'), "wire JSON must stay single-line");
        let (_, validated) = validate_wire(&wire).expect("JSON-escaped wire validates");
        assert_eq!(validated.args["name"].as_str(), Some(with_nl));

        // 6. CLI arg containing raw NUL byte rejected.
        assert!(parse_argv(&["server.select".into(), "bad\0name".into()]).is_err());
    }

    #[test]
    fn run_recover_accepts_bounded_timeout_and_rejects_invalid_timeout() {
        let ok = format!(
            r#"{{"v":{PROTOCOL},"action":"run","args":{{"operation":"recover","timeout":12}}}}"#
        );
        let (_, req) = validate_wire(&ok).expect("run recover with bounded timeout must validate");
        assert_eq!(req.args["timeout"].as_i64(), Some(12));

        let no_timeout = format!(
            r#"{{"v":{PROTOCOL},"action":"run","args":{{"operation":"recover"}}}}"#
        );
        assert!(validate_wire(&no_timeout).is_ok(), "run recover without timeout remains valid");

        for bad in [
            format!(r#"{{"v":{PROTOCOL},"action":"run","args":{{"operation":"recover","timeout":0}}}}"#),
            format!(r#"{{"v":{PROTOCOL},"action":"run","args":{{"operation":"recover","timeout":116}}}}"#),
            format!(r#"{{"v":{PROTOCOL},"action":"run","args":{{"operation":"disarm","timeout":10}}}}"#),
            format!(r#"{{"v":{PROTOCOL},"action":"run","args":{{"operation":"arm","deadline":9999999999,"timeout":10}}}}"#),
        ] {
            assert!(validate_wire(&bad).is_err(), "invalid run timeout must be rejected: {bad}");
        }
    }

    #[test]
    fn drops_commands_parse_and_render_record_ids() {
        let id = "A43E7072-94C8-4420-845B-79A4AA141177";
        let del = parse_argv(&["drops".into(), "delete".into(), id.into()]).unwrap();
        assert_eq!(del.action, "drops.delete");
        assert_eq!(del.args["id"], id);
        assert!(parse_argv(&["drops".into(), "delete".into()]).is_err(), "missing id must fail usage");
        assert_eq!(parse_argv(&["drops".into(), "clear".into()]).unwrap().action, "drops.clear");

        let reply = json!({
            "ok": true,
            "result": {
                "drops": [{"id": id, "outcome": "recovered", "duration_seconds": 12}]
            }
        });
        assert!(render("drops", &reply, true).contains(id));
        assert!(render("drops", &reply, false).contains(id));
    }
}
