use super::{Action, Arg};

const ON: &[Arg] = &[Arg::positional("on", "bool", true)];
const RULE: Arg = Arg::positional("rule", "string", true);
const NAME: &[Arg] = &[Arg::positional("name", "string", true)];

const fn write(
    id: &'static str,
    cli: &'static [&'static str],
    args: &'static [Arg],
    human: &'static str,
    feature: &'static str,
    summary: &'static str,
) -> Action {
    Action {
        id,
        cli,
        args,
        kind: "write",
        human,
        feature,
        summary,
    }
}

pub const ACTIONS: &[Action] = &[
    write(
        "connect",
        &["connect"],
        &[Arg {
            name: "server",
            kind: "string",
            required: false,
            flag: Some("--server"),
            values: &[],
        }],
        "phone",
        "cisco",
        "发起连接，可指定已配置的服务器",
    ),
    write(
        "disconnect",
        &["disconnect"],
        &[],
        "none",
        "cisco",
        "断开连接",
    ),
    write(
        "retry-login",
        &["retry-login"],
        &[],
        "phone",
        "phone-approval",
        "立即重试待重试的登录",
    ),
    write(
        "server.switch",
        &["server", "switch"],
        NAME,
        "phone",
        "cisco",
        "切换服务器，已有连接时重新连接",
    ),
    write(
        "server.select",
        &["server", "select"],
        NAME,
        "none",
        "cisco",
        "选择下一次连接使用的服务器",
    ),
    write(
        "server.sync",
        &["server", "sync"],
        &[],
        "none",
        "cisco-import",
        "从本机 Cisco 重新导入服务器列表",
    ),
    write(
        "mode.set",
        &["mode", "set"],
        &[Arg {
            values: &["cisco", "own"],
            ..Arg::positional("mode", "enum", true)
        }],
        "phone",
        "own-connection",
        "切换 Cisco 或自建连接",
    ),
    write(
        "split.direct.set",
        &["split", "direct"],
        ON,
        "none",
        "split-direct",
        "设置分流直连开关",
    ),
    write(
        "split.proxy.set",
        &["split", "proxy"],
        ON,
        "none",
        "split-proxy",
        "设置分流代理开关",
    ),
    write(
        "drop-protection.set",
        &["drop-protection"],
        ON,
        "none",
        "drop-protection",
        "设置断线保护开关",
    ),
    write(
        "egress.set",
        &["egress", "set"],
        ON,
        "none",
        "egress",
        "设置出口保护总开关",
    ),
    write(
        "egress.rule.set",
        &["egress", "rule", "set"],
        &[RULE, Arg::positional("on", "bool", true)],
        "none",
        "egress",
        "开启或暂停一条出口保护",
    ),
    write(
        "egress.recheck",
        &["egress", "recheck"],
        &[RULE],
        "none",
        "egress",
        "重新检查一条出口保护",
    ),
    write(
        "config.set",
        &["config", "set"],
        &[
            Arg::positional("key", "string", true),
            Arg::positional("value", "string", true),
        ],
        "none",
        "config-share",
        "设置一个配置键，名单等结构化值使用 JSON",
    ),
    write(
        "config.import",
        &["config", "import"],
        &[
            Arg::positional("path", "path", true),
            Arg {
                flag: Some("--snapshot"),
                ..Arg::positional("snapshot", "bool", false)
            },
            Arg {
                flag: Some("--replace-dns"),
                ..Arg::positional("replace_dns", "bool", false)
            },
        ],
        "none",
        "config-share",
        "合并分享配置，可显式替换 DNS，或用 --snapshot 恢复本机设置",
    ),
    write(
        "recover",
        &["recover"],
        &[],
        "admin",
        "network-recovery",
        "恢复网络，需要在系统对话框确认",
    ),
    write(
        "drops.clear",
        &["drops", "clear"],
        &[],
        "none",
        "sleep-drop-history",
        "清空掉线记录",
    ),
    write(
        "drops.delete",
        &["drops", "delete"],
        &[Arg::positional("id", "string", true)],
        "none",
        "sleep-drop-history",
        "删除指定掉线记录",
    ),
    write(
        "geo.update",
        &["geo", "update"],
        &[],
        "none",
        "site-lists",
        "现在更新网站清单",
    ),
    write(
        "helper.install",
        &["helper", "install"],
        &[],
        "admin",
        "background-service",
        "安装或更新后台服务",
    ),
    write(
        "app.update.check",
        &["app", "update", "check"],
        &[],
        "none",
        "app-update",
        "检查 App 更新",
    ),
    write(
        "app.update.skip",
        &["app", "update", "skip"],
        &[],
        "none",
        "app-update",
        "跳过当前可用的 App 版本",
    ),
    write(
        "app.update.install",
        &["app", "update", "install"],
        &[],
        "none",
        "app-update",
        "安装当前可用的 App 更新",
    ),
    write(
        "app.quit",
        &["app", "quit"],
        &[],
        "none",
        "cli-control",
        "退出 App 并断开 VPN",
    ),
];

#[cfg(test)]
mod tests {
    use super::super::{parse_argv, validate_wire};
    use serde_json::json;

    fn parse(words: &[&str]) -> serde_json::Value {
        let argv = words
            .iter()
            .map(|word| (*word).into())
            .collect::<Vec<String>>();
        serde_json::to_value(parse_argv(&argv).unwrap()).unwrap()
    }

    #[test]
    fn parses_write_options_and_prefers_longest_command() {
        assert_eq!(
            parse(&["connect", "--server", "VPN A"])["args"],
            json!({"server":"VPN A"})
        );
        assert_eq!(parse(&["split", "direct", "off"])["args"]["on"], false);
        assert_eq!(parse(&["drops", "clear"])["action"], "drops.clear");
        assert_eq!(
            parse(&["egress", "rule", "set", "12", "on"])["args"],
            json!({"rule":"12","on":true})
        );
        assert_eq!(
            parse(&["config", "import", "/tmp/config.toml", "--snapshot"])["args"]["snapshot"],
            true
        );
        assert_eq!(
            parse(&["config", "import", "--replace-dns", "/tmp/config.toml"])["args"],
            json!({"path":"/tmp/config.toml","replace_dns":true})
        );
        assert_eq!(
            parse(&[
                "config",
                "import",
                "/tmp/config.toml",
                "--replace-dns=false"
            ])["args"]["replace_dns"],
            false
        );
    }

    #[test]
    fn rejects_unregistered_actions_missing_fields_and_invalid_values() {
        for request in [
            r#"{"v":1,"action":"split.direct.set","args":{"on":1}}"#,
            r#"{"v":1,"action":"mode.set","args":{"mode":"auto"}}"#,
            r#"{"v":1,"action":"egress.recheck","args":{}}"#,
            r#"{"v":1,"action":"connect","args":{"password":"placeholder"}}"#,
            r#"{"v":1,"action":"config.import","args":{"path":""}}"#,
            r#"{"v":1,"action":"uninstall","args":{}}"#,
        ] {
            assert!(validate_wire(request).is_err(), "{request}");
        }
    }
}
