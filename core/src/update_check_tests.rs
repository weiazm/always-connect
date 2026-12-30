use super::*;

fn v(s: &str) -> Version {
    Version::parse(s).unwrap()
}

const NOTES_0_7_30: &str = r#"### 亮点变化
- **命令行配置与界面能力对齐**：`alwaysconnect config import` 现支持直接导入含完整代理链接（含凭据）的分享配置文件并自动写入钥匙串，效果与在界面中粘贴导入一致；包含凭据的文件会强制校验为仅当前用户可读（`0600`），避免放宽文件权限造成泄露（DESIGN §130）。
- **补齐代理链路配置键**：`alwaysconnect config get/set` 新增 `proxy.cisco`（支持 TCP 代理失败后经公司连接重连的开关）与 `proxy.fallback`（按名称指定或清空下一顺位备用代理），配合 `local.proxy_order` 可完整通过命令行编排代理优先级与降级链。

### 验证说明
- CI 全套通过。

## What's Changed
* 放开命令行导入含完整代理链接的分享配置并补齐代理配置键（0.7.30） by @weiazm in https://github.com/weiazm/always-connect/pull/231
"#;

const NOTES_0_7_31: &str = r#"### 主要变化
- **手机确认的小弹窗回来了**：等手机确认时如果面板开着，关掉面板后小弹窗会补弹（0.7.22 起不会）。自己点 × 关掉的不再弹。
- **连接过程只说下一步该做什么**：「在手机上点确认」「输入验证码」。验证码写还剩多久，并说明登录期间电脑上不了外网；面板不再露出引擎的英文提示。
- **没通过时原地「重新登录」**：验证码错、超时或手机确认没通过，在同一张卡片上重新登录，不用先放开网络；也可以「恢复直连」。
- **登录期间面板更清爽**：红色大按钮换成一行「登录期间暂停上网 · 取消并恢复直连」。掉线重连时的红色按钮不变。
- **图标**：轮到你操作时显示橙色手机或钥匙；再点一次图标能关上面板。
- **代理切换修复**：SS2022 等代理连上后马上被掐断时，现在会自动改走 Cisco 或后面的代理（DESIGN §131）。

### 验证说明
- CI 全套通过。
"#;

const NOTES_0_7_32: &str = r#"### 主要变化
- **不用证书登录时，分流和出口保护也生效了**：以前登录证书选「不使用证书」，或钥匙串里没有可用证书时，分流直连、分流代理和出口保护都不起作用，出口保护还照样显示生效中。感谢 @linyupaipai 的修复。
- **打开出口保护不再卡在「正在连接」**：连上之后才打开断线保护，再打开出口保护时，以前会停在「正在连接」并一直断网，用证书登录也会遇到。现在会用原来的登录自动重连，通常几秒，不需要再次确认。

### 不用证书登录的人请留意
- 以前保存过、一直没生效的分流和出口保护规则，更新后会开始生效，请先看一眼设置。
"#;

const NOTES_0_7_33: &str = r#"### 主要变化
- **Wi-Fi 和网线同时在用时，不再整机断网**：以前唤醒电脑后再插上扩展坞或网线，Cisco 显示已连接，所有网站和代理却都打不开。
- **菜单栏图标说的是能不能上网**：绿锁表示真的能用。连着 Cisco 却什么网站都打不开时，图标变成红色感叹号。
- **断开马上生效**：后台再忙，点断开也会立即处理；后台没有回应时，本机端口会按时放掉，不影响下次登录。
- **断开之后不会自己连回去**：点了断开、后台服务恰好重启时，以前 App 会重新连上，现在按你的选择保持断开。
- **网络卡片不再错怪网线**：断线保护暂停了上网时，会直接说明是暂停，不再让你去检查网线或 Wi-Fi。

### 命令行
- `alwaysconnect status --json` 新增 `network`。
"#;

const NOTES_0_7_34: &str = r#"### 主要变化
这一版把平时容易打破程序默认假设的 35 种现实场景提前梳理并一起修好，同时把随机组合演练查出的死锁、状态卡顿和断开超时一并解决。

- **双网卡和换网更稳**：登录没完成或只开代理时插上网线，会跟着系统正在用的网络走。
- **托管代理自己恢复，并发不再撞上限**：只开代理时插拔网线、代理服务器域名暂时查不到或换了地址，都会自己恢复。
- **登录、改密码与证书体验更清楚**：等手机确认或重试期间合盖睡眠，醒来立刻按实际经过的时间重算。
- **防火墙、DNS 与局域网共存**：系统防火墙被别的程序关掉会自动重新启用。
- **分流规则、出口保护与设置更防误伤**：网站清单自动更新或改无关规则，不再切断线路没变的长连接。
- **异常系统状态也有出路**：在系统设置里关掉后台项目、磁盘满、第二个用户也开着 App，都会明确说明并保留恢复网络的出路。
- **断开与状态读取更快**：修好换网与域名自检碰上时的死锁。

### 命令行
- 命令行请求被 App 拒绝时，会直接说明原因。

## What's Changed
* 0.7.34 by @weiazm in https://github.com/weiazm/always-connect/pull/236
"#;

fn release_with_body(tag: &str, draft: bool, pre: bool, body: Option<&str>) -> serde_json::Value {
    let mut obj = serde_json::json!({
        "tag_name": tag,
        "html_url": format!("https://github.com/o/r/releases/tag/{tag}"),
        "draft": draft,
        "prerelease": pre,
        "name": tag,
        "assets": []
    });
    if let Some(body) = body {
        obj["body"] = serde_json::json!(body);
    }
    obj
}

fn release(tag: &str, draft: bool, pre: bool) -> serde_json::Value {
    release_with_body(tag, draft, pre, None)
}

fn list(items: &[serde_json::Value]) -> String {
    serde_json::Value::Array(items.to_vec()).to_string()
}

#[test]
fn parses_tags_and_bundle_versions() {
    assert_eq!(v("v0.1.0"), v("0.1.0"));
    assert_eq!(v("1.2"), v("1.2.0"));
    assert_eq!(v("V2"), v("2.0.0"));
    assert_eq!(v("1.0.0+build.5"), v("1.0.0"));
    assert_eq!(v(" 0.3.1 ").display(), "0.3.1");
    assert_eq!(v("0.2-beta.1").display(), "0.2.0-beta.1");
    for bad in [
        "", "v", "latest", "1..2", "1.x", "1.0-", "1.0-a..b", "-1.0", "1.2.3.4a",
    ] {
        assert!(Version::parse(bad).is_none(), "{bad:?}");
    }
}

#[test]
fn orders_numerically_and_prereleases_below_releases() {
    assert!(v("0.10.0") > v("0.9.0"));
    assert!(v("1.0.0") > v("0.99.99"));
    assert!(v("1.0.1") > v("1.0"));
    assert!(v("1.0.0-beta") < v("1.0.0"));
    assert!(v("1.0.0-beta") > v("0.9.9"));
    let chain = [
        "1.0.0-alpha",
        "1.0.0-alpha.1",
        "1.0.0-alpha.beta",
        "1.0.0-beta",
        "1.0.0-beta.2",
        "1.0.0-beta.11",
        "1.0.0-rc.1",
        "1.0.0",
    ];
    for pair in chain.windows(2) {
        assert!(v(pair[0]) < v(pair[1]), "{} < {}", pair[0], pair[1]);
    }
}

#[test]
fn picks_the_newest_release_including_prereleases() {
    let body = list(&[
        release("v0.2.0", false, false),
        release("v0.3.0-beta.1", false, true),
        release("v0.1.0", false, true),
    ]);
    let Decision::Newer {
        version,
        tag,
        url,
        prerelease,
        summary,
    } = decide("0.1.0", &body, None)
    else {
        panic!("expected newer");
    };
    assert_eq!(version, "0.3.0-beta.1");
    assert_eq!(tag, "v0.3.0-beta.1");
    // Crosses 0.2.0 and 0.3.0-beta.1 -> opens the releases list page.
    assert_eq!(url, "https://github.com/o/r/releases");
    assert!(prerelease);
    assert_eq!(summary.version_count, 2);
    assert_eq!(summary.from_version.as_deref(), Some("0.2.0"));
    assert!(!summary.truncated);
    assert!(summary.panel_items.is_empty());
    assert!(summary.groups.is_empty());
}

#[test]
fn drafts_never_count() {
    let body = list(&[release("v9.0.0", true, false), release("v0.1.0", false, true)]);
    assert_eq!(decide("0.1.0", &body, None), Decision::Current);
}

#[test]
fn same_or_older_is_current() {
    let body = list(&[release("v0.1.0", false, true)]);
    assert_eq!(decide("0.1.0", &body, None), Decision::Current);
    assert_eq!(decide("0.2.0", &body, None), Decision::Current);
    let body = list(&[release("v0.2.0-rc.1", false, true)]);
    assert_eq!(decide("0.2.0", &body, None), Decision::Current);
    assert_eq!(decide("0.1.0", "[]", None), Decision::Current);
}

#[test]
fn skipped_version_hides_until_a_later_one() {
    let body = list(&[release("v0.2.0", false, false)]);
    assert_eq!(
        decide("0.1.0", &body, Some("0.2.0")),
        Decision::Skipped {
            version: "0.2.0".into()
        }
    );
    let body = list(&[
        release("v0.2.0", false, false),
        release("v0.3.0", false, false),
    ]);
    assert!(matches!(
        decide("0.1.0", &body, Some("0.2.0")),
        Decision::Newer { ref version, .. } if version == "0.3.0"
    ));
}

#[test]
fn non_lists_and_foreign_pages_are_not_releases() {
    let not_found = r#"{"message":"Not Found","documentation_url":"https://docs.github.com"}"#;
    assert_eq!(decide("0.1.0", not_found, None), Decision::Unreadable);
    assert_eq!(decide("0.1.0", "<html>login</html>", None), Decision::Unreadable);
    assert_eq!(decide("dev", "[]", None), Decision::Unreadable);
    let foreign = r#"[{"tag_name":"v9.0.0","html_url":"https://evil.example/x","draft":false,"prerelease":false}]"#;
    assert_eq!(decide("0.1.0", foreign, None), Decision::Current);
    let odd_tag = list(&[release("nightly", false, true)]);
    assert_eq!(decide("0.1.0", &odd_tag, None), Decision::Current);
}

#[test]
fn parses_real_release_notes_0_7_30_through_0_7_34() {
    assert_eq!(
        parse_highlights(NOTES_0_7_30),
        vec!["命令行配置与界面能力对齐", "补齐代理链路配置键"]
    );
    assert_eq!(
        parse_highlights(NOTES_0_7_31),
        vec![
            "手机确认的小弹窗回来了",
            "连接过程只说下一步该做什么",
            "没通过时原地「重新登录」",
            "登录期间面板更清爽",
            "图标",
            "代理切换修复",
        ]
    );
    assert_eq!(
        parse_highlights(NOTES_0_7_32),
        vec![
            "不用证书登录时，分流和出口保护也生效了",
            "打开出口保护不再卡在「正在连接」",
        ]
    );
    assert_eq!(
        parse_highlights(NOTES_0_7_33),
        vec![
            "Wi-Fi 和网线同时在用时，不再整机断网",
            "菜单栏图标说的是能不能上网",
            "断开马上生效",
            "断开之后不会自己连回去",
            "网络卡片不再错怪网线",
        ]
    );
    assert_eq!(
        parse_highlights(NOTES_0_7_34),
        vec![
            "双网卡和换网更稳",
            "托管代理自己恢复，并发不再撞上限",
            "登录、改密码与证书体验更清楚",
            "防火墙、DNS 与局域网共存",
            "分流规则、出口保护与设置更防误伤",
            "异常系统状态也有出路",
            "断开与状态读取更快",
        ]
    );
    for notes in [NOTES_0_7_30, NOTES_0_7_31, NOTES_0_7_32, NOTES_0_7_33, NOTES_0_7_34] {
        let report = check_release_notes(notes);
        assert!(report.is_ok(), "real notes failed lint: {report:?}");
    }
}

#[test]
fn single_version_keeps_tag_url_and_bounds_panel_and_settings() {
    let body = list(&[
        release_with_body("v0.7.34", false, false, Some(NOTES_0_7_34)),
        release_with_body("v0.7.33", false, false, Some(NOTES_0_7_33)),
    ]);
    let Decision::Newer {
        version,
        url,
        summary,
        ..
    } = decide("0.7.33", &body, None)
    else {
        panic!("expected newer");
    };
    assert_eq!(version, "0.7.34");
    assert_eq!(url, "https://github.com/o/r/releases/tag/v0.7.34");
    assert_eq!(summary.version_count, 1);
    assert_eq!(summary.from_version, None);
    assert!(!summary.truncated);
    assert_eq!(
        summary.panel_items,
        vec![
            "双网卡和换网更稳",
            "托管代理自己恢复，并发不再撞上限",
            "登录、改密码与证书体验更清楚",
        ]
    );
    // 0.7.34 has 7 titles: 3 shown in panel -> 4 more.
    assert_eq!(summary.panel_more, 4);
    assert_eq!(summary.groups.len(), 1);
    assert_eq!(summary.groups[0].version, "0.7.34");
    assert_eq!(summary.groups[0].items.len(), 5);
    assert_eq!(summary.groups[0].total, 7);
    assert_eq!(summary.older_versions, 0);
}

#[test]
fn ignores_empty_malformed_and_whats_changed_only_bodies() {
    for raw in [
        "",
        "   \n\n  ",
        "## What's Changed\n* fix bug by @dev in https://github.com/o/r/pull/1\n",
        "### 验证说明\n- **不该抓到这里**：因为不是主要变化\n",
        "### 主要变化\n这一版只有一句普通说明，没有加粗列表项。\n- 没有加粗的条目\n",
    ] {
        assert!(parse_highlights(raw).is_empty(), "should be empty for {raw:?}");
        assert!(!check_release_notes(raw).is_ok());
    }
}

#[test]
fn sanitizes_control_bidi_markdown_and_malicious_links_and_truncates() {
    let long = "一二三四五六七八九十一二三四五六七八九十一二三四五六七八九十一二三四五六七八九十超长尾巴";
    let body = format!(
        "### 主要变化\n\
         - **[点这里](javascript:alert(1)) 和 ![图](https://evil.example/a.png) `修复` <script>x</script> <https://evil.example>**：说明\n\
         - **含\u{202E}反转\u{2066}控制\0与\t制表符\r**：说明\n\
         - **{long}**：说明\n\
         - **保留 [方括号] 和（括号）**：说明\n"
    );
    let items = parse_highlights(&body);
    assert_eq!(items.len(), 4);
    assert_eq!(items[0], "点这里 和 图 修复 x");
    assert!(!items[0].contains("javascript:"));
    assert!(!items[0].contains("evil.example"));
    assert!(!items[0].contains('<'));
    assert!(!items[0].contains('`'));
    assert_eq!(items[1], "含反转控制与 制表符");
    assert!(!items[1].chars().any(|c| c.is_control() || is_invisible_or_bidi(c)));
    assert_eq!(items[2].chars().count(), MAX_TITLE_CHARS);
    assert!(items[2].ends_with('…'));
    assert_eq!(items[3], "保留 [方括号] 和（括号）");

    let report = check_release_notes(&body);
    assert!(!report.is_ok());
    assert_eq!(report.too_long.len(), 1);
    assert_eq!(report.too_long[0].1, long.chars().count());
}

#[test]
fn spans_two_versions_and_fills_panel_from_older_release() {
    let body = list(&[
        release_with_body("v0.7.32", false, false, Some(NOTES_0_7_32)), // 2 items
        release_with_body("v0.7.31", false, false, Some(NOTES_0_7_31)), // 6 items
        release_with_body("v0.7.30", false, false, Some(NOTES_0_7_30)), // current
    ]);
    let Decision::Newer {
        version,
        url,
        summary,
        ..
    } = decide("0.7.30", &body, None)
    else {
        panic!("expected newer");
    };
    assert_eq!(version, "0.7.32");
    assert_eq!(url, "https://github.com/o/r/releases");
    assert_eq!(summary.version_count, 2);
    assert_eq!(summary.from_version.as_deref(), Some("0.7.31"));
    assert!(!summary.truncated);
    // 2 items from 0.7.32 + 1 item from 0.7.31 = 3 items; 2 + 6 - 3 = 5 more.
    assert_eq!(
        summary.panel_items,
        vec![
            "不用证书登录时，分流和出口保护也生效了",
            "打开出口保护不再卡在「正在连接」",
            "手机确认的小弹窗回来了",
        ]
    );
    assert_eq!(summary.panel_more, 5);
    assert_eq!(summary.groups.len(), 2);
    assert_eq!(summary.groups[0].version, "0.7.32");
    assert_eq!(summary.groups[1].version, "0.7.31");
    assert_eq!(summary.groups[1].items.len(), 5);
    assert_eq!(summary.groups[1].total, 6);
    assert_eq!(summary.older_versions, 0);
}

#[test]
fn spans_five_versions_with_earlier_skipped_release_included() {
    let body = list(&[
        release_with_body("v0.7.34", false, false, Some(NOTES_0_7_34)), // 7
        release_with_body("v0.7.33", false, false, Some(NOTES_0_7_33)), // 5
        release_with_body("v0.7.32", false, false, Some(NOTES_0_7_32)), // 2 (previously skipped)
        release_with_body("v0.7.31", false, false, Some(NOTES_0_7_31)), // 6
        release_with_body("v0.7.30", false, false, Some(NOTES_0_7_30)), // 2
        release("v0.7.29", false, false),
    ]);
    // User skipped 0.7.32 earlier; updating to 0.7.34 still includes 0.7.32.
    let Decision::Newer {
        version,
        url,
        summary,
        ..
    } = decide("0.7.29", &body, Some("0.7.32"))
    else {
        panic!("expected newer");
    };
    assert_eq!(version, "0.7.34");
    assert_eq!(url, "https://github.com/o/r/releases");
    assert_eq!(summary.version_count, 5);
    assert_eq!(summary.from_version.as_deref(), Some("0.7.30"));
    assert!(!summary.truncated);
    // Total across 5 releases = 7 + 5 + 2 + 6 + 2 = 22; panel shows 3 -> 19 more.
    assert_eq!(summary.panel_items.len(), 3);
    assert_eq!(summary.panel_more, 19);
    // Settings shows 3 groups (0.7.34, 0.7.33, 0.7.32), leaving 2 older (0.7.31, 0.7.30).
    let group_versions: Vec<&str> = summary.groups.iter().map(|g| g.version.as_str()).collect();
    assert_eq!(group_versions, vec!["0.7.34", "0.7.33", "0.7.32"]);
    assert_eq!(summary.older_versions, 2);
}

#[test]
fn skips_intermediate_release_without_notes_and_dedups_prereleases() {
    let pre_33 = "### 主要变化\n- **0.7.33 预发布重复项**：不该重复出现\n";
    let pre_31_only = "### 主要变化\n- **孤立预发布改动**：无对应正式版时保留\n";
    let body = list(&[
        release_with_body("v0.7.34", false, false, Some(NOTES_0_7_34)),
        release_with_body("v0.7.33", false, false, Some("## What's Changed\n* auto")), // no notes
        release_with_body("v0.7.33-beta.1", false, true, Some(pre_33)), // has stable 0.7.33 -> excluded
        release_with_body("v0.7.32", false, false, Some(NOTES_0_7_32)),
        release_with_body("v0.7.31-beta.1", false, true, Some(pre_31_only)), // no stable 0.7.31 -> included
        release("v0.7.30", false, false),
    ]);
    let Decision::Newer { summary, .. } = decide("0.7.30", &body, None) else {
        panic!("expected newer");
    };
    // Included releases: 0.7.34, 0.7.33 (no notes), 0.7.32, 0.7.31-beta.1 -> 4 versions.
    assert_eq!(summary.version_count, 4);
    assert_eq!(summary.from_version.as_deref(), Some("0.7.31-beta.1"));
    // 0.7.33 has no parseable notes so it is omitted from groups; 0.7.33-beta.1 is deduped.
    let group_versions: Vec<&str> = summary.groups.iter().map(|g| g.version.as_str()).collect();
    assert_eq!(group_versions, vec!["0.7.34", "0.7.32", "0.7.31-beta.1"]);
    assert_eq!(summary.older_versions, 0);
    // 7 + 2 + 1 = 10 total; 3 shown -> 7 more.
    assert_eq!(summary.panel_more, 7);
}

#[test]
fn target_prerelease_is_included_with_previous_stable_releases() {
    let pre_35 = "### 主要变化\n- **新预发布实验项**：测试\n";
    let body = list(&[
        release_with_body("v0.7.35-beta.1", false, true, Some(pre_35)),
        release_with_body("v0.7.34", false, false, Some(NOTES_0_7_34)),
        release("v0.7.33", false, false),
    ]);
    let Decision::Newer {
        version,
        prerelease,
        url,
        summary,
        ..
    } = decide("0.7.33", &body, None)
    else {
        panic!("expected newer");
    };
    assert_eq!(version, "0.7.35-beta.1");
    assert!(prerelease);
    assert_eq!(url, "https://github.com/o/r/releases");
    assert_eq!(summary.version_count, 2);
    assert_eq!(summary.panel_items[0], "新预发布实验项");
    assert_eq!(summary.panel_items[1], "双网卡和换网更稳");
    assert_eq!(summary.panel_items[2], "托管代理自己恢复，并发不再撞上限");
    assert_eq!(summary.panel_more, 5); // 1 + 7 - 3
}

#[test]
fn truncated_when_current_version_is_absent_from_page() {
    // Current 0.7.10 is older than everything on this page: never report a fake total.
    let body = list(&[
        release_with_body("v0.7.34", false, false, Some(NOTES_0_7_34)),
        release_with_body("v0.7.33", false, false, Some(NOTES_0_7_33)),
        release_with_body("v0.7.32", false, false, Some(NOTES_0_7_32)),
    ]);
    let Decision::Newer { url, summary, .. } = decide("0.7.10", &body, None) else {
        panic!("expected newer");
    };
    assert!(summary.truncated);
    assert_eq!(summary.from_version, None);
    assert_eq!(summary.panel_more, 0);
    assert_eq!(summary.older_versions, 0);
    assert_eq!(url, "https://github.com/o/r/releases");
    assert_eq!(summary.panel_items.len(), 3);
    assert_eq!(summary.groups.len(), 3);
}

#[test]
fn json_for_the_app() {
    let body = list(&[
        release_with_body("v0.2.0", false, false, Some("### 主要变化\n- **更快更稳**：说明\n")),
        release("v0.1.0", false, false),
    ]);
    let json: serde_json::Value =
        serde_json::from_str(&to_json(&decide("0.1.0", &body, None))).unwrap();
    assert_eq!(json["status"], "newer");
    assert_eq!(json["version"], "0.2.0");
    assert_eq!(json["url"], "https://github.com/o/r/releases/tag/v0.2.0");
    assert_eq!(json["prerelease"], false);
    assert_eq!(json["version_count"], 1);
    assert_eq!(json["truncated"], false);
    assert_eq!(json["panel_items"], serde_json::json!(["更快更稳"]));
    assert_eq!(json["panel_more"], 0);
    assert_eq!(json["groups"][0]["version"], "0.2.0");
    assert_eq!(json["older_versions"], 0);
    assert_eq!(to_json(&Decision::Current), r#"{"status":"current"}"#);
}
