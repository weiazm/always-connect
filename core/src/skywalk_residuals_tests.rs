use super::*;

fn en_iface(n: u32) -> String {
    format!("en{n}")
}

#[test]
fn parses_macos_27_layout_and_separates_user_vs_system() {
    let iface = en_iface(0);
    let sample = format!(
        "Proto Local Address                                 Remote Address                                InBytes      OutBytes     InPkts/InSPkts     OutPkts/OutSPkts   SvC NetIf    Port Adv Flags             Local State  Remote State Local RTT  Remote RTT Process.PID\n\
         quic4 192.0.2.2.54000                               198.51.100.1.443                              4646         6117         18/0               19/0               BE  {iface}      25   0   tc-q------------_  MULTIPLE     MULTIPLE                           Safari.681\n\
         quic4 192.0.2.2.54001                               198.51.100.2.443                              4646         6117         18/0               19/0               BE  {iface}      26   0   tc-q------------_  MULTIPLE     MULTIPLE                           Google Chrome H.712\n\
         quic4 192.0.2.2.49791                               198.51.100.3.443                              5758         6850         10/0               12/0               BE  {iface}      18   0   tc-q------------_  MULTIPLE     MULTIPLE                           networkservicepr.570\n\
         tcp4  192.0.2.2.52858                               198.51.100.4.443                              1200         3400         5/0                6/0                BE  {iface}      10   0   tc-qwe----------_  ESTABLISHED  ESTABLISHED                        trustd.190(appstored.137)\n\
         tcp4  192.0.2.2.52859                               198.51.100.5.443                              1200         3400         5/0                6/0                BE  {iface}      1    0   tc-qwe----------_  ESTABLISHED  ESTABLISHED                        kernel_task.0(curl.900)\n\
         quic6 *.52606                                       *.*                                           0            0            0/0                0/0                BE  {iface}      9    0   --lq------------_                                                  replicatord.519\n\
         quic6 2001:db8:1::2.58632                           2001:db8:2::1.443                             0            0            0/0                0/0                BE  {iface}      24   0   tc-q------------_  CLOSED       CLOSED                             ClosedApp.100\n\
         quic6 2001:db8:1::2.58633                           2001:db8:2::1.443                             100          200          2/0                3/0                BE  utun4    4    0   tc-q------------_  MULTIPLE     MULTIPLE                           TunnelApp.101\n\
         udp4  192.0.2.2.5353                                224.0.0.251.5353                              100          200          2/0                3/0                BE  {iface}      14   0   tc-q------------_  SINGLE       SINGLE                             mDNSUser.102\n"
    );
    let parsed = parse_skywalk_flows(&sample);
    assert_eq!(
        parsed,
        ParseOutcome::Parsed {
            user_apps: vec!["Google Chrome H".into(), "Safari".into()],
            user_display_apps: vec!["Google Chrome".into(), "Safari".into()],
            user_flow_count: 2,
            system_processes: vec!["networkservicepr".into(), "trustd".into()],
            system_flow_count: 2,
            unparsed_physical_rows: 0,
        }
    );
}

#[test]
fn parses_macos_15_layout_and_webkit_fallback_never_blames_safari_alone() {
    let iface = en_iface(0);
    let sample = format!(
        "Proto Local Address             Remote Address            InBytes  OutBytes InPkts OutPkts SvC NetIf Port Flags             Local State Remote State Process.PID\n\
         quic6 2001:db8:1::2.59794       2001:db8:2::1.443         5051     5227     18     18      BE  {iface}   14   tc-q------------_ MULTIPLE    MULTIPLE     com.apple.WebKit.441\n\
         tcp4  192.0.2.2.60000           198.51.100.9.443          100      200      2      3       BE  {iface}   15   tc-qweN---------_ ESTABLISHED ESTABLISHED  DeadNonviable.442\n"
    );
    let parsed = parse_skywalk_flows(&sample);
    let snap = evaluate(FilterState::Empty, parsed);
    assert_eq!(snap.status, ResidualStatus::Detected);
    // Without PID resolution, WebKit must NOT be mislabeled as "Safari" alone.
    assert_eq!(
        snap.user_display_apps,
        vec!["Safari 或其他显示网页的程序".to_owned()]
    );
    let notice = snap.panel_notice.unwrap();
    assert!(notice.contains("Safari 或其他显示网页的程序"), "notice={notice}");
    assert!(notice.contains("退出再打开它就好"), "notice={notice}");
}

#[test]
fn pid_responsible_path_maps_webkit_to_real_owner_and_classifies_unknown_system_daemons() {
    let iface = en_iface(0);
    let sample = format!(
        "Proto Local Address Remote Address InBytes OutBytes InPkts/InSPkts OutPkts/OutSPkts SvC NetIf Port Adv Flags Local State Remote State Local RTT Remote RTT Process.PID\n\
         quic4 192.0.2.2.50001 198.51.100.1.443 100 200 1/0 1/0 BE {iface} 20 0 tc-q------------_ MULTIPLE MULTIPLE - - com.apple.WebKit.456\n\
         quic4 192.0.2.2.50002 198.51.100.2.443 100 200 1/0 1/0 BE {iface} 21 0 tc-q------------_ MULTIPLE MULTIPLE - - com.apple.WebKit.457\n\
         quic4 192.0.2.2.50003 198.51.100.3.443 100 200 1/0 1/0 BE {iface} 22 0 tc-q------------_ MULTIPLE MULTIPLE - - FutureAppleDaemon.789\n\
         quic4 192.0.2.2.50004 198.51.100.4.443 100 200 1/0 1/0 BE {iface} 23 0 tc-q------------_ MULTIPLE MULTIPLE - - UnknownWidget.790\n\
         quic4 192.0.2.2.50005 198.51.100.5.443 100 200 1/0 1/0 BE {iface} 24 0 tc-q------------_ MULTIPLE MULTIPLE - - HelperRenderer.791\n"
    );
    let parsed = parse_skywalk_flows_with(&sample, |pid| match pid {
        // Mail's WebKit networking process -> responsible PID is Mail.app, NEVER Safari!
        456 => Some("/System/Applications/Mail.app/Contents/MacOS/Mail".to_owned()),
        // Safari's WebKit networking process (Cryptex path on macOS 15+) -> Safari.
        457 => Some(
            "/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app/Contents/MacOS/Safari"
                .to_owned(),
        ),
        // Unknown Apple daemon under /System/Library -> system process automatically!
        789 => Some("/System/Library/PrivateFrameworks/Future.framework/FutureAppleDaemon".to_owned()),
        // Standalone desktop widget (.appex) -> system process, never ask user to quit!
        790 => Some("/System/Applications/Stocks.app/Contents/PlugIns/UnknownWidget.appex/Contents/MacOS/UnknownWidget".to_owned()),
        // Nested helper inside user app bundle -> outermost .app display name!
        791 => Some("/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper.app/Contents/MacOS/Code Helper".to_owned()),
        _ => None,
    });
    let snap = evaluate(FilterState::Empty, parsed);
    assert_eq!(snap.status, ResidualStatus::Detected);
    assert_eq!(
        snap.user_display_apps,
        vec![
            "Mail".to_owned(),
            "Safari".to_owned(),
            "Visual Studio Code".to_owned(),
        ]
    );
    assert_eq!(snap.user_flow_count, 3);
    assert_eq!(
        snap.system_processes,
        vec!["FutureAppleDaemon".to_owned(), "UnknownWidget".to_owned()]
    );
    assert_eq!(snap.system_flow_count, 2);
    // PIDs must NEVER appear in serialized JSON!
    let json = serde_json::to_string(&snap).unwrap();
    for pid in ["456", "457", "789", "790", "791"] {
        assert!(!json.contains(pid), "PID {pid} leaked in {json}");
    }
}

#[test]
fn system_only_residuals_stay_silent_in_panel_and_notifications_but_report_in_checkup_and_status() {
    let iface = en_iface(1);
    let sample = format!(
        "Proto Local Address Remote Address InBytes OutBytes InPkts/InSPkts OutPkts/OutSPkts SvC NetIf Port Adv Flags Local State Remote State Local RTT Remote RTT Process.PID\n\
         quic4 192.0.2.2.50000 198.51.100.10.443 1000 2000 5/0 6/0 BE {iface} 12 0 tc-q------------_ MULTIPLE MULTIPLE 14ms 18ms WeatherWidget.555\n"
    );
    let snap = evaluate(FilterState::Empty, parse_skywalk_flows(&sample));
    assert_eq!(snap.status, ResidualStatus::Detected);
    assert_eq!(snap.user_flow_count, 0);
    assert_eq!(snap.system_flow_count, 1);
    // Item 1: Panel and notifications MUST be None for system-only residuals!
    assert_eq!(snap.panel_notice, None);
    assert_eq!(snap.notice_protection, None);
    assert_eq!(snap.notice_vpn_and_protection, None);
    assert_eq!(snap.notice_vpn_only, None);
    // Checkup still reports it honestly as informational.
    let item = checkup_item(&snap);
    assert_eq!(item.id, "protection.pre_flows");
    assert!(item.informational);
    assert!(item.detail.contains("系统后台另有开机前的旧连接"), "detail={}", item.detail);
}

#[test]
fn unknown_status_stays_silent_in_panel_and_pf_present_error_never_becomes_clear() {
    let empty_table = "Proto Local Address Remote Address InBytes OutBytes InPkts OutPkts SvC NetIf Port Flags Local State Remote State Process.PID\n";
    let clear = evaluate(FilterState::Empty, parse_skywalk_flows(empty_table));
    assert_eq!(clear.status, ResidualStatus::Clear);
    assert_eq!(clear.panel_notice, None);

    let perm_err = "sysctlbyname for buffer length failed: Operation not permitted\n";
    let unk = evaluate(FilterState::Empty, parse_skywalk_flows(perm_err));
    assert_eq!(unk.status, ResidualStatus::Unknown);
    // Item 2: Unknown MUST NOT appear in panel or notifications!
    assert_eq!(unk.panel_notice, None);
    assert_eq!(unk.notice_protection, None);
    assert_eq!(unk.notice_vpn_and_protection, None);
    assert_eq!(unk.notice_vpn_only, None);
    // Checkup MUST report warning!
    let item = checkup_item(&unk);
    assert!(item.warning);
    assert!(item.detail.contains("没能确认"), "detail={}", item.detail);

    // Item 5: PfPresent + command failure MUST ALSO be Unknown (Helper restarts mid-boot!).
    let pf_err = evaluate(FilterState::PfPresent, parse_skywalk_flows(perm_err));
    assert_eq!(pf_err.status, ResidualStatus::Unknown);
    assert_eq!(pf_err.panel_notice, None);
}

#[test]
fn single_unparsed_physical_row_forces_unknown_instead_of_clear() {
    let iface = en_iface(0);
    // 3 good rows on lo0/utun + 1 unparseable row on en0 -> MUST NOT be Clear!
    let sample = format!(
        "Proto Local Address Remote Address InBytes OutBytes InPkts/InSPkts OutPkts/OutSPkts SvC NetIf Port Adv Flags Local State Remote State Local RTT Remote RTT Process.PID\n\
         tcp4  127.0.0.1.50001 127.0.0.1.8080 100 100 1/0 1/0 BE lo0 1 0 tc-q------------_ ESTABLISHED ESTABLISHED - - app.10\n\
         tcp4  127.0.0.1.50002 127.0.0.1.8081 100 100 1/0 1/0 BE lo0 1 0 tc-q------------_ ESTABLISHED ESTABLISHED - - app.11\n\
         quic4 192.0.2.2.50003 198.51.100.3.443 100 100 1/0 1/0 BE {iface} WEIRD_NEW_MACOS_FORMAT Safari.99\n"
    );
    let parsed = parse_skywalk_flows(&sample);
    let snap = evaluate(FilterState::Empty, parsed);
    assert_eq!(snap.unparsed_physical_rows, 1);
    assert_eq!(snap.status, ResidualStatus::Unknown);
    assert_eq!(snap.panel_notice, None);
    let item = checkup_item(&snap);
    assert!(item.warning);
    assert!(item.detail.contains("1 条网络记录未能识别"), "detail={}", item.detail);
}

#[test]
fn unchecked_default_is_checking_and_cached_json_is_none_before_first_scan() {
    let def = Snapshot::default();
    assert_eq!(def.status, ResidualStatus::Checking);
    // Reset global state under test to verify pre-scan behavior.
    {
        let mut st = store().lock().unwrap_or_else(|e| e.into_inner());
        *st = State::default();
    }
    record_before_first_anchor_touch_with(|| Some(String::new()));
    assert_eq!(cached_snapshot().status, ResidualStatus::Checking);
    assert_eq!(cached_snapshot_json(), None);
}

#[test]
fn snapshot_json_contains_no_addresses_ports_or_pids() {
    let iface = en_iface(0);
    let sample = format!(
        "Proto Local Address Remote Address InBytes OutBytes InPkts/InSPkts OutPkts/OutSPkts SvC NetIf Port Adv Flags Local State Remote State Local RTT Remote RTT Process.PID\n\
         quic4 192.0.2.88.54321 198.51.100.77.443 500 600 4/0 5/0 BE {iface} 20 0 tc-q------------_ MULTIPLE MULTIPLE Safari.9876\n\
         quic4 192.0.2.88.54322 198.51.100.78.443 500 600 4/0 5/0 BE {iface} 21 0 tc-q------------_ MULTIPLE MULTIPLE Chrome.9877\n\
         quic4 192.0.2.88.54323 198.51.100.79.443 500 600 4/0 5/0 BE {iface} 22 0 tc-q------------_ MULTIPLE MULTIPLE networkservicepr.9878\n"
    );
    let snap = evaluate(FilterState::Empty, parse_skywalk_flows(&sample));
    let json = serde_json::to_string(&snap).unwrap();
    for forbidden in ["192.0.2.88", "198.51.100.77", "54321", "9876", "9877", "9878"] {
        assert!(!json.contains(forbidden), "leaked {forbidden} in {json}");
    }
    assert!(json.contains("Safari"));
    assert!(json.contains("Chrome"));
    assert!(json.contains("networkservicepr"));
    let notice = snap.panel_notice.as_deref().unwrap();
    // Two apps: list BOTH names explicitly without "等 2 个程序".
    assert!(notice.contains("Chrome、Safari 还有"), "notice={notice}");
    assert!(!notice.contains("等 2 个程序"), "notice={notice}");
    let vpn_only = snap.notice_vpn_only.as_deref().unwrap();
    assert!(vpn_only.contains("不走 Cisco VPN"), "vpn_only={vpn_only}");
    assert!(!vpn_only.contains("断线保护"), "vpn_only must not mention 断线保护: {vpn_only}");
    let vpn_and_prot = snap.notice_vpn_and_protection.as_deref().unwrap();
    assert!(vpn_and_prot.contains("不走 Cisco VPN，断线保护也拦不住"), "vpn_and_prot={vpn_and_prot}");
    let item = checkup_item(&snap);
    assert!(item.detail.contains("开机时自动打开"), "detail={}", item.detail);
}

#[test]
fn parses_macos_27_spaced_rtt_units_without_corrupting_process_name() {
    let iface = en_iface(0);
    let sample = format!(
        "Proto Local Address                                 Remote Address                                InBytes      OutBytes     InPkts/InSPkts     OutPkts/OutSPkts   SvC NetIf    Port Adv Flags             Local State  Remote State Local RTT  Remote RTT Process.PID\n\
         tcp4  192.0.2.2.50101                               198.51.100.1.443                              1200         900          8/0                7/0                BE  {iface}     10   0 tc-qwe----------_ ESTABLISHED  ESTABLISHED  0.13 ms     0.22 ms parsecd.560\n\
         tcp4  192.0.2.2.50102                               198.51.100.2.443                              800          600          4/0                3/0                BE  {iface}     11   0 tc-qwe----------_ ESTABLISHED  -            -           0.45 ms com.apple.geod.591\n\
         quic4 192.0.2.2.50103                               198.51.100.3.14433                            2400         3600         12/0               14/0               BE  {iface}     14   0 tc-q------------_ MULTIPLE     -            -           -       quic-reminder-pr.888\n\
         tcp4  192.0.2.2.50104                               198.51.100.4.443                              500          500          2/0                2/0                BE  {iface}     15   0 tc-qwe----------_ ESTABLISHED  ESTABLISHED  1.5 ms      2.8 ms  Google Chrome Helper.991\n"
    );
    let snap = evaluate(FilterState::Empty, parse_skywalk_flows(&sample));
    assert_eq!(snap.status, ResidualStatus::Detected);
    assert_eq!(
        snap.user_display_apps,
        vec!["Google Chrome".to_owned(), "quic-reminder-pr".to_owned()]
    );
    assert_eq!(snap.user_flow_count, 2);
    assert_eq!(
        snap.system_processes,
        vec!["com.apple.geod".to_owned(), "parsecd".to_owned()]
    );
    assert_eq!(snap.system_flow_count, 2);
    assert!(!snap.user_apps.iter().any(|a| a.contains("ms")));
}

#[test]
fn choose_effective_path_prefers_user_app_responsible_and_ignores_sshd_or_launchd() {
    // Mail's WebKit XPC helper -> responsible is Mail.app -> chooses Mail.app
    let mail_wk = choose_effective_exec_path(
        Some("/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking".into()),
        Some("/System/Applications/Mail.app/Contents/MacOS/Mail".into()),
    );
    assert_eq!(
        classify_exec_path(mail_wk.as_deref().unwrap(), "com.apple.WebKit"),
        ProcessClass::UserApp {
            raw: "com.apple.WebKit".into(),
            display: "Mail".into(),
        }
    );

    // User app launched under sshd-session -> sshd must NOT turn it into System!
    let ssh_app = choose_effective_exec_path(
        Some("/tmp/NotSafariViewer.app/Contents/MacOS/com.apple.WebKit.Networking".into()),
        Some("/usr/libexec/sshd-session".into()),
    );
    assert_eq!(
        classify_exec_path(ssh_app.as_deref().unwrap(), "com.apple.WebKit"),
        ProcessClass::UserApp {
            raw: "com.apple.WebKit".into(),
            display: "NotSafariViewer".into(),
        }
    );

    // WebKit XPC helper when responsible PID cannot be resolved (returned self /
    // symbol missing / parent exiting): own_path is `/System/Library/.../*.xpc/...`,
    // MUST still classify as UserApp ("Safari 或其他显示网页的程序"), NEVER System!
    let unresolved_wk = choose_effective_exec_path(
        Some("/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking".into()),
        None,
    );
    assert_eq!(
        classify_exec_path(unresolved_wk.as_deref().unwrap(), "com.apple.WebKit"),
        ProcessClass::UserApp {
            raw: "com.apple.WebKit".into(),
            display: "Safari 或其他显示网页的程序".into(),
        }
    );

    // System daemon under launchd -> stays System via own_path.
    let sys_d = choose_effective_exec_path(
        Some("/System/Library/PrivateFrameworks/Future.framework/FutureAppleDaemon".into()),
        Some("/sbin/launchd".into()),
    );
    assert_eq!(
        classify_exec_path(sys_d.as_deref().unwrap(), "FutureAppleDaemon"),
        ProcessClass::System("FutureAppleDaemon".into())
    );
}

#[test]
fn panel_notice_lists_up_to_three_app_names_before_summarizing() {
    let mk = |apps: &[&str]| {
        let mut s = Snapshot::default();
        s.status = ResidualStatus::Detected;
        s.user_display_apps = apps.iter().map(|a| (*a).to_owned()).collect();
        s.user_flow_count = apps.len();
        format_notice(&s, NoticeContext::VpnAndProtection).unwrap()
    };
    let n1 = mk(&["Safari"]);
    assert!(n1.starts_with("Safari 还有"), "n1={n1}");
    assert!(n1.ends_with("退出再打开它就好"), "n1={n1}");

    let n2 = mk(&["Google Chrome", "Safari"]);
    assert!(n2.starts_with("Google Chrome、Safari 还有"), "n2={n2}");
    assert!(!n2.contains("等 2 个程序"), "n2={n2}");

    let n3 = mk(&["Google Chrome", "Mail", "Safari"]);
    assert!(n3.starts_with("Google Chrome、Mail、Safari 还有"), "n3={n3}");
    assert!(!n3.contains("等 3 个程序"), "n3={n3}");

    let n4 = mk(&["Google Chrome", "Microsoft Edge", "Visual Studio Code", "Safari"]);
    assert!(
        n4.starts_with("Google Chrome、Microsoft Edge、Visual Studio Code 等 4 个程序还有"),
        "n4={n4}"
    );
}

#[test]
fn filter_state_parser_handles_all_forms() {
    assert_eq!(parse_filter_state(Some("")), FilterState::Empty);
    assert_eq!(parse_filter_state(Some("socket")), FilterState::Empty);
    assert_eq!(parse_filter_state(Some("pf")), FilterState::PfPresent);
    assert_eq!(parse_filter_state(Some("pf,ipf")), FilterState::PfPresent);
    assert_eq!(parse_filter_state(Some("socket pf")), FilterState::PfPresent);
    assert_eq!(parse_filter_state(None), FilterState::Unknown);
}
