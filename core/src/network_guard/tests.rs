use super::*;

fn write_pfctl_stub(dir: &std::path::Path, extra: &str) -> PathBuf {
    let tool = dir.join("pfctl-stub");
    let body = format!(
        r#"#!/bin/sh
d=$(dirname "$0")
{extra}
case "$*" in
    -E) echo "Token: 42" >&2 ;;
    '-s info') echo "Status: Enabled" ;;
    '-a com.apple/300.AlwaysConnect -s rules')
        if [ -f "$d/rules" ]; then cat "$d/rules"; else echo "block drop out quick all"; fi ;;
    *" -f -") echo load >> "$d/loads"; cat > "$d/rules" ;;
    *"-F rules") : > "$d/rules" ;;
esac
"#
    );
    std::fs::write(&tool, body).unwrap();
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o700)).unwrap();
    tool
}

#[test]
fn new_split_rules_keep_the_tunnel_set_allowlist() {
    // A split connection keeps its tunnel set in the blocking form and
    // carries the login port for later drops. New split rules arriving
    // then (a site-list update) must not swap in the login allowlist:
    // that dropped the proxy server and the written networks (§115).
    let dir = tempfile::tempdir().unwrap();
    let tool = write_pfctl_stub(dir.path(), "");
    let guard = Arc::new(Guard::new(Settings { support_dir: dir.path().to_owned(), boot: Some("B1".into()),
        grace: Duration::from_secs(120), pfctl: Some(tool.to_string_lossy().into_owned()) }));
    guard.owner_attached();
    let count = || std::fs::read_to_string(dir.path().join("loads")).unwrap().lines().count();
    let rules = || std::fs::read_to_string(dir.path().join("rules")).unwrap();
    let holder = guard.new_own_holder();
    let tunnel = Inputs { tunnel_if: "utun5".into(), gateway_ips: vec!["192.0.2.1".into()], physical_if: "en0".into(),
        allow_networks: vec!["198.51.100.7/32".into(), "192.168.0.0/16".into()], direct_table: true,
        strict_dns: true, login_port: Some(443), ..Inputs::default() };
    assert_eq!(guard.apply(&holder, false, &tunnel), None);
    let loaded = count();
    let original = guard.held_record_snapshot().unwrap();
    assert!(rules().contains("to 198.51.100.7/32 no state"));
    assert_eq!(guard.update_login_networks("directnet:203.0.113.0/24"), None);
    assert_eq!(guard.held_record_snapshot(), Some(original));
    assert_eq!(count(), loaded);
    assert!(rules().contains("to 198.51.100.7/32 no state"));
    assert!(rules().contains("to 192.168.0.0/16 no state"));
}

#[test]
fn held_login_networks_load_once_per_change_and_preserve_the_login() {
    let dir = tempfile::tempdir().unwrap();
    let tool = write_pfctl_stub(dir.path(), "");
    let guard = Arc::new(Guard::new(Settings { support_dir: dir.path().to_owned(), boot: Some("B1".into()),
        grace: Duration::from_secs(120), pfctl: Some(tool.to_string_lossy().into_owned()) }));
    guard.owner_attached();
    let count = || std::fs::read_to_string(dir.path().join("loads")).unwrap().lines().count();
    let rules = || std::fs::read_to_string(dir.path().join("rules")).unwrap();
    assert_eq!(guard.update_login_networks("directnet:198.51.100.0/24"), None);
    let holder = guard.new_own_holder();
    let inputs = Inputs::login("en0", vec!["192.0.2.1".into()], 443);
    guard.install_login(&holder, &inputs).unwrap();
    let original = guard.held_record_snapshot().unwrap();
    assert!(rules().contains("to 198.51.100.0/24 no state"));
    let updated = "directnet:203.0.113.0/24\nexcept:ipcidr:203.0.113.128/25\n\
                   directnet:1.2.3.4/33\ndirectnet:::1/128\nipcidr:192.0.2.0/24";
    assert_eq!(guard.update_login_networks(updated), None);
    let after = guard.held_record_snapshot().unwrap();
    assert_eq!(after, Record {
        inputs: Inputs { allow_networks: LoginNetworks { rules: vec!["203.0.113.0/25".into()], ..Default::default() }.on("en0"), ..original.inputs.clone() },
        ..original
    });
    assert!(rules().contains("to 203.0.113.0/25 no state"));
    for forbidden in ["203.0.113.128", "198.51.100.", "1.2.3.4", "::1/128", "192.0.2.0/24"] {
        assert!(!rules().contains(forbidden), "{forbidden}");
    }
    assert_eq!(guard.update_login_networks(updated), None);
    assert_eq!(count(), 2);
    assert_eq!(guard.update_login_networks(""), None);
    assert!(!rules().contains("to 203.0.113."));
    assert_eq!(count(), 3);

    // 本地局域网直连 off: only the rules' own networks stay open.
    assert_eq!(guard.update_login_networks("directnet:198.51.100.0/24"), None);
    let open = guard.held_record_snapshot().unwrap().inputs.allow_networks;
    guard.close_lan(true);
    assert_eq!(guard.held_record_snapshot().unwrap().inputs.allow_networks, ["198.51.100.0/24"]);
    guard.install_login(&holder, &inputs).unwrap();
    assert_eq!(guard.held_record_snapshot().unwrap().inputs.allow_networks, ["198.51.100.0/24"], "the next login opened it again");
    guard.close_lan(false);
    assert_eq!(guard.held_record_snapshot().unwrap().inputs.allow_networks, open);

    // What the gateway left out follows the same switch, in this connection only.
    let modem = "to 172.31.240.0/20 no state";
    guard.note_gateway_networks(&holder, &["172.31.240.0/20".into()]);
    guard.install_login(&holder, &inputs).unwrap();
    assert!(rules().contains(modem));
    guard.close_lan(true);
    assert!(!rules().contains(modem));
    guard.close_lan(false);
    assert!(rules().contains(modem));
    let next = guard.new_own_holder();
    guard.note_gateway_networks(&holder, &["172.31.240.0/20".into()]);
    guard.install_login(&next, &inputs).unwrap();
    assert!(!rules().contains(modem), "another connection has not heard from its gateway yet");
}

#[test]
fn the_lan_switch_shows_in_whether_the_list_covers_the_macs_own_address() {
    let own = [u32::from(std::net::Ipv4Addr::new(192, 168, 127, 2))];
    let list = |networks: &[&str]| networks.iter().map(|n| n.to_string()).collect::<Vec<_>>();
    assert_eq!(lan_left_out(&list(&["192.168.127.0/24", "203.0.113.0/24"]), &own), Some(false));
    assert_eq!(lan_left_out(&list(&["192.168.0.0/16"]), &own), Some(false));
    assert_eq!(lan_left_out(&list(&["203.0.113.0/24"]), &own), Some(true));
    assert_eq!(lan_left_out(&[], &own), Some(true));
    assert_eq!(lan_left_out(&[], &[]), None, "no network: nothing to tell by");
}

#[test]
fn startup_removes_the_legacy_proxy_anchor_and_reference_only() {
    let dir = tempfile::tempdir().unwrap();
    let tool = dir.path().join("pfctl-stub");
    std::fs::write(&tool, r#"#!/bin/sh
d=$(dirname "$0")
printf '%s\n' "$*" >> "$d/calls"
if [ -f "$d/fail" ] && [ "$*" = '-a com.apple/301.AlwaysConnectProxy -F rules' ]; then exit 1; fi
"#).unwrap();
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o700)).unwrap();
    let guard = Guard::new(Settings { support_dir: dir.path().to_owned(), boot: Some("B1".into()),
        grace: Duration::from_secs(120), pfctl: Some(tool.to_string_lossy().into_owned()) });
    let token = dir.path().join("proxy-pf-token");
    let calls = dir.path().join("calls");
    let fail = dir.path().join("fail");
    std::fs::write(&token, "42\n").unwrap();
    std::fs::write(&fail, "").unwrap();
    guard.clear_legacy_proxy_at_start();
    assert!(token.is_file());
    assert_eq!(std::fs::read_to_string(&calls).unwrap().lines().count(), 2);
    std::fs::remove_file(fail).unwrap();
    std::fs::remove_file(&calls).unwrap();
    guard.clear_legacy_proxy_at_start();
    assert!(!token.exists());
    assert_eq!(std::fs::read_to_string(calls).unwrap(), concat!(
        "-a com.apple/301.AlwaysConnectProxy -F nat\n",
        "-a com.apple/301.AlwaysConnectProxy -F rules\n",
        "-X 42\n",
    ));
}

#[test]
fn failed_table_removal_is_not_reported_as_clean() {
    let dir = tempfile::tempdir().unwrap();
    let tool = write_pfctl_stub(dir.path(), "case \"$*\" in *delete*) [ ! -f \"$d/allow-delete\" ] && exit 1;; esac");
    let guard = Arc::new(Guard::new(Settings { support_dir: dir.path().to_owned(), boot: Some("B1".into()),
        grace: Duration::from_secs(120), pfctl: Some(tool.to_string_lossy().into()) }));
    let inputs = Inputs { tunnel_if: "utun5".into(), gateway_ips: vec!["198.51.100.1".into()],
        physical_if: "en0".into(), allow_networks: vec![], local_dns_servers: vec![], tunnel_dns_servers: vec![], direct_table: true, strict_dns: false, block_direct: false, ..Inputs::default() };
    let holder = guard.new_own_holder();
    assert!(guard.apply(&holder, false, &inputs).is_none());
    assert!(guard.add_direct(&["203.0.113.9".into()]));
    assert!(guard.refresh_bootstrap_dns("en5", &["192.168.2.1".into()]));
    let (_, refreshed) = guard.held_locked().unwrap();
    assert_eq!(refreshed.physical_if, "en5");
    assert_eq!(refreshed.local_dns_servers, vec!["192.168.2.1"]);
    assert_eq!(guard.direct_addresses_locked(), vec!["203.0.113.9"]);
    assert!(!guard.remove_direct(&["203.0.113.9".into()]));
    assert_eq!(guard.direct_addresses_locked(), vec!["203.0.113.9"]);
    std::fs::write(dir.path().join("allow-delete"), "").unwrap();
    assert!(guard.remove_direct(&["203.0.113.9".into()]));
    assert!(guard.direct_addresses_locked().is_empty());
}

#[test]
fn service_restart_keeps_base_protection_without_replaying_dynamic_bypasses() {
    let dir = tempfile::tempdir().unwrap();
    let tool = write_pfctl_stub(dir.path(), "");
    let settings = || Settings { support_dir: dir.path().to_owned(), boot: Some("B1".into()), grace: Duration::from_secs(120), pfctl: Some(tool.to_string_lossy().into()) };
    let guard = Arc::new(Guard::new(settings())); guard.owner_attached(); let holder = guard.new_own_holder();
    let inputs = Inputs { tunnel_if: "utun5".into(), gateway_ips: vec!["198.51.100.1".into()], physical_if: "en0".into(), allow_networks: vec![], local_dns_servers: vec![], tunnel_dns_servers: vec![], direct_table: true, strict_dns: true, block_direct: false, ..Inputs::default() };
    assert!(guard.apply(&holder, false, &inputs).is_none()); assert!(guard.add_direct(&["203.0.113.9".into()]));
    let recovered = Arc::new(Guard::new(settings())); recovered.adopt_at_start(); recovered.owner_attached();
    assert!(recovered.is_holding_locked()); assert!(recovered.held_locked().unwrap().1.block_direct);
    assert!(!recovered.expected_rules_snapshot().unwrap().contains("pass out quick to <ac_direct>"));
    assert_eq!(recovered.direct_addresses_locked(), vec!["203.0.113.9"]);
    recovered.release(None, reason::USER);
}

#[test]
fn a_hold_left_by_the_retired_native_engine_is_adopted_and_can_always_be_released() {
    // Versions before §124 held the network as "cisco" (a kill switch for
    // Cisco's own client) and wrote two fields that no longer exist.
    let dir = tempfile::tempdir().unwrap();
    let tool = write_pfctl_stub(dir.path(), "");
    let rules = || std::fs::read_to_string(dir.path().join("rules")).unwrap();
    let start = || {
        std::fs::write(dir.path().join("guard.json"), r#"{"bootSession":"B1","token":"7","holder":"cisco","connected":true,
            "inputs":{"tunnelIf":"utun9","gatewayIps":["198.51.100.7"],"physicalIf":"en0","allowNetworks":[],"allowDNS":true,
            "loginPort":443,"loginUDP":true,"loginGeneration":3}}"#).unwrap();
        let guard = Arc::new(Guard::new(Settings { support_dir: dir.path().to_owned(), boot: Some("B1".into()),
            grace: Duration::from_secs(120), pfctl: Some(tool.to_string_lossy().into_owned()) }));
        guard.adopt_at_start();
        guard.owner_attached();
        guard
    };
    // Fail closed first: no tunnel of the old client, no open DNS, TCP to the gateway only.
    let guard = start();
    assert!(guard.is_holding_locked() && guard.is_blocking_own_snapshot());
    assert!(rules().contains("proto tcp to 198.51.100.7 port 443 no state"));
    assert!(rules().ends_with("block drop out quick all\n") && !rules().contains("utun9"));
    // The user's "restore the direct network" lets go of it.
    guard.release(None, reason::USER);
    assert!(!guard.is_holding_locked() && rules().is_empty());
    assert!(!dir.path().join("guard.json").exists());
    // A new connection takes it over and can release it as its own.
    let guard = start();
    let holder = guard.new_own_holder();
    guard.install_login(&holder, &Inputs::login("en0", vec!["192.0.2.1".into()], 443)).unwrap();
    assert_eq!(guard.holder_locked().as_deref(), Some(holder.as_str()));
    assert!(!rules().contains("198.51.100.7"));
    guard.release(Some(&holder), reason::USER);
    assert!(!guard.is_holding_locked() && rules().is_empty());
}

#[test]
fn swift_records_still_decode() {
    let old = r#"{"bootSession":"B","token":"10088","holder":"cisco","connected":false,
        "inputs":{"tunnelIf":"utun99","gatewayIps":["198.51.100.7"],"physicalIf":"en0","allowNetworks":[],"allowDNS":true}}"#;
    let r: Record = serde_json::from_str(old).unwrap();
    assert_eq!(r.inputs.local_dns_servers, Vec::<String>::new());
    assert!(!r.inputs.direct_table && r.direct.is_none() && r.token.as_deref() == Some("10088"));
    let json = serde_json::to_string(&r).unwrap();
    assert!(!json.contains("allowDNS") && json.contains("\"localDNSServers\":[]") && json.contains("\"bootSession\":\"B\""));
    assert_eq!(Pfctl::parse_token("No ALTQ support in kernel\nToken : 10093\n").as_deref(), Some("10093"));
    assert!(is_ip("2001:db8::5") && is_ip("203.0.113.1") && !is_ip("not-an-ip"));
}

#[test]
fn full_apply_restores_direct_table_even_when_reload_clears_it() {
    let dir = tempfile::tempdir().unwrap();
    let tool = dir.path().join("pfctl-stub");
    std::fs::write(&tool, r#"#!/bin/sh
D=$(dirname "$0")
if [ "$1" = -E ];then echo 'Token : 123' >&2;exit 0;fi
if [ "$*" = '-s info' ];then echo 'Status: Enabled';exit 0;fi
if [ "$*" = '-a com.apple/300.AlwaysConnect -s rules' ];then cat "$D/rules";exit 0;fi
if [ "$5" = -f ];then cat > "$D/rules"; : > "$D/table";exit 0;fi
if [ "$5" = -T ];then
  op=$6;shift 6
  case "$op" in
    replace|flush)
      if [ -f "$D/fail-final" ] && /usr/bin/grep -q 'pass out quick to <ac_direct>' "$D/rules";then exit 1;fi
      : > "$D/table";;
  esac
  case "$op" in add|replace) for ip do echo "$ip" >> "$D/table";done;;esac
fi
exit 0
"#).unwrap();
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o700)).unwrap();
    let guard = Arc::new(Guard::new(Settings { support_dir: dir.path().to_owned(), boot: Some("B1".into()), grace: Duration::from_secs(120), pfctl: Some(tool.to_string_lossy().into()) }));
    guard.owner_attached(); let holder = guard.new_own_holder();
    let inputs = Inputs { tunnel_if: "utun5".into(), gateway_ips: vec!["198.51.100.1".into()], physical_if: "en0".into(), direct_table: true, strict_dns: true, ..Inputs::default() };
    assert!(guard.add_direct(&["203.0.113.9".into()]));
    assert!(guard.apply(&holder, false, &inputs).is_none());
    assert_eq!(std::fs::read_to_string(dir.path().join("table")).unwrap(), "203.0.113.9\n", "final rule reload must not leave an empty table");
    std::fs::write(dir.path().join("fail-final"), "").unwrap();
    assert!(guard.apply(&holder, false, &inputs).is_some());
    assert!(guard.held_locked().unwrap().1.block_direct, "failure after activation must return to the conservative base");
    assert!(!std::fs::read_to_string(dir.path().join("rules")).unwrap().contains("pass out quick to <ac_direct>"));
    guard.release(None, reason::USER);
}

#[test]
fn gateway_bootstrap_does_not_replace_an_active_engines_physical_dns() {
    let dir = tempfile::tempdir().unwrap();
    let tool = write_pfctl_stub(dir.path(), "");
    let guard = Arc::new(Guard::new(Settings { support_dir: dir.path().to_owned(), boot: Some("B1".into()), grace: Duration::from_secs(120), pfctl: Some(tool.to_string_lossy().into()) })); guard.owner_attached();
    let engine = crate::oc_engine::Engine::new(crate::oc_engine::Config { no_routes: true, test_active: true, support_dir: dir.path().to_string_lossy().into(), script_path: "/usr/bin/true".into(), ..Default::default() }, crate::oc_engine::Hooks { state: Box::new(|_, _| {}), terminal: Box::new(|_| {}), network_available: Box::new(|| true), physical_network: Box::new(|_| None), local_dns: Box::new(|_| vec![]), system_roots: Box::new(|| None), verify_bundled_code: Box::new(|_| false), stopped: Box::new(|| {}) }, guard.clone());
    let holder = engine.holder(); let inputs = Inputs { tunnel_if: "utun5".into(), physical_if: "en7".into(), gateway_ips: vec!["198.51.100.1".into()], local_dns_servers: vec!["192.168.7.1".into()], strict_dns: true, ..Default::default() };
    assert!(guard.apply(&holder, false, &inputs).is_none());
    let changed = guard.refresh_bootstrap_dns("en0", &["192.168.1.1".into()]); let held = guard.held_locked().unwrap().1;
    engine.stop(false, false); drop(engine); guard.release(None, reason::USER);
    assert!(!changed, "a resolver call cannot override the active engine's physical path"); assert_eq!(held.physical_if, "en7"); assert_eq!(held.local_dns_servers, vec!["192.168.7.1"]);
}

#[test]
fn disabled_pf_drops_stale_token_reenables_and_verifies_rules() {
    // Another program ran `pfctl -d`: our cached token is stale. Loading
    // rules and the minute audit must drop it, re-run `-E`, and confirm
    // pf is enabled and our anchor rules are active (DESIGN §138, F-18).
    let dir = tempfile::tempdir().unwrap();
    let tool = dir.path().join("pfctl-stub");
    std::fs::write(&tool, r#"#!/bin/sh
d=$(dirname "$0")
printf '%s\n' "$*" >> "$d/calls"
case "$*" in
    -E)
        n=$(( $(cat "$d/tok" 2>/dev/null || echo 0) + 1 ))
        echo "$n" > "$d/tok"
        if [ ! -f "$d/refuse-enable" ]; then echo 1 > "$d/enabled"; fi
        echo "Token : 100$n" >&2 ;;
    '-s info')
        if [ -f "$d/enabled" ]; then echo 'Status: Enabled for 0 days'; else echo 'Status: Disabled'; fi ;;
    '-a com.apple/300.AlwaysConnect -s rules')
        if [ -f "$d/hide-rules" ]; then exit 0; fi
        [ -f "$d/rules" ] && cat "$d/rules" ;;
    *" -f -")
        cat > "$d/rules" ;;
    *"-F rules")
        : > "$d/rules" ;;
esac
"#).unwrap();
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o700)).unwrap();
    let guard = Arc::new(Guard::new(Settings { support_dir: dir.path().to_owned(), boot: Some("B1".into()),
        grace: Duration::from_secs(120), pfctl: Some(tool.to_string_lossy().into_owned()) }));
    guard.owner_attached();
    let holder = guard.new_own_holder();
    let inputs = Inputs { tunnel_if: "utun5".into(), gateway_ips: vec!["192.0.2.1".into()], physical_if: "en0".into(),
        allow_networks: vec!["192.168.1.0/24".into()], direct_table: true, strict_dns: true, ..Inputs::default() };
    assert!(guard.add_direct(&["203.0.113.9".into()]));
    assert_eq!(guard.apply(&holder, false, &inputs), None);
    assert_eq!(guard.held_record_snapshot().unwrap().token.as_deref(), Some("1001"));

    // Simulate external `pfctl -d`: pf disabled, anchor cleared.
    std::fs::remove_file(dir.path().join("enabled")).unwrap();
    std::fs::write(dir.path().join("rules"), "").unwrap();

    // Next apply drops stale token 1001, runs -E again, reloads anchor, confirms active.
    assert_eq!(guard.apply(&holder, false, &inputs), None);
    assert!(dir.path().join("enabled").exists(), "pf must be re-enabled");
    assert_eq!(guard.held_record_snapshot().unwrap().token.as_deref(), Some("1002"));
    assert!(std::fs::read_to_string(dir.path().join("rules")).unwrap().contains("block drop out quick all"));

    // If -E leaves pf disabled, load must fail instead of reporting success.
    std::fs::remove_file(dir.path().join("enabled")).unwrap();
    std::fs::write(dir.path().join("refuse-enable"), "").unwrap();
    assert!(guard.apply(&holder, false, &inputs).is_some(), "disabled pf after load must fail");
    std::fs::remove_file(dir.path().join("refuse-enable")).unwrap();

    // Recover cleanly, then verify missing anchor readback fails load.
    assert_eq!(guard.apply(&holder, false, &inputs), None);
    std::fs::write(dir.path().join("hide-rules"), "").unwrap();
    assert!(guard.apply(&holder, false, &inputs).is_some(), "empty anchor after load must fail");
    std::fs::remove_file(dir.path().join("hide-rules")).unwrap();
    assert_eq!(guard.apply(&holder, false, &inputs), None);

    // Minute audit: does not reload when healthy, re-enables and reloads when pfctl -d ran.
    let before_calls = std::fs::read_to_string(dir.path().join("calls")).unwrap();
    assert_eq!(guard.audit_pf(&holder), None);
    let after_healthy = std::fs::read_to_string(dir.path().join("calls")).unwrap();
    assert_eq!(before_calls.matches("-f -").count(), after_healthy.matches("-f -").count());

    std::fs::remove_file(dir.path().join("enabled")).unwrap();
    std::fs::write(dir.path().join("rules"), "").unwrap();
    assert_eq!(guard.audit_pf(&holder), None);
    assert!(dir.path().join("enabled").exists(), "minute audit must re-enable pf");
    assert!(std::fs::read_to_string(dir.path().join("rules")).unwrap().contains("block drop out quick all"));
    // Never touches foreign rules or runs `-F all`.
    let calls = std::fs::read_to_string(dir.path().join("calls")).unwrap();
    assert!(!calls.contains("-F all") && !calls.contains("-f /etc/pf.conf"));
}

#[test]
fn status_reads_do_not_wait_for_slow_pfctl() {
    // Regression (§141): while a 4 s pfctl load holds Guard::state, every
    // read-only status query (is_holding, is_blocking_own, held, direct_addresses,
    // has_pending_login_deadline) must return immediately without blocking.
    let dir = tempfile::tempdir().unwrap();
    let started = dir.path().join("pf-started");
    let release = dir.path().join("pf-release");
    let extra = format!(
        r#"case "$*" in
    *" -f -")
        if [ -f "$d/slow-once" ]; then
            rm -f "$d/slow-once"
            : > "{}"
            i=0
            while [ ! -f "{}" ] && [ "$i" -lt 200 ]; do
                sleep 0.02
                i=$((i + 1))
            done
        fi ;;
esac"#,
        started.display(),
        release.display(),
    );
    let tool = write_pfctl_stub(dir.path(), &extra);
    let guard = Arc::new(Guard::new(Settings {
        support_dir: dir.path().to_owned(),
        boot: Some("B1".into()),
        grace: Duration::from_secs(120),
        pfctl: Some(tool.to_string_lossy().into_owned()),
    }));
    guard.owner_attached();
    let holder = guard.new_own_holder();
    let inputs = Inputs {
        tunnel_if: "utun5".into(),
        gateway_ips: vec!["192.0.2.1".into()],
        physical_if: "en0".into(),
        allow_networks: vec!["192.168.1.0/24".into()],
        direct_table: true,
        strict_dns: true,
        ..Inputs::default()
    };
    assert_eq!(guard.apply(&holder, false, &inputs), None);

    // Arm the 4-second pfctl stall and start a concurrent apply on a worker thread.
    std::fs::write(dir.path().join("slow-once"), "").unwrap();
    let worker_guard = Arc::clone(&guard);
    let worker_holder = holder.clone();
    let worker_inputs = inputs.clone();
    let worker = std::thread::spawn(move || worker_guard.apply(&worker_holder, false, &worker_inputs));

    let wait_start = Instant::now();
    while !started.exists() {
        assert!(wait_start.elapsed() < Duration::from_secs(3), "pfctl stub did not start");
        std::thread::sleep(Duration::from_millis(10));
    }

    // While pfctl holds Guard::state, status reads must finish well under 0.5 s.
    let read_start = Instant::now();
    assert!(guard.is_holding_snapshot());
    assert!(guard.is_blocking_own_snapshot());
    assert!(guard.held_snapshot().is_some());
    assert!(!guard.has_pending_login_deadline_snapshot());
    let _ = guard.direct_addresses_snapshot();
    let elapsed = read_start.elapsed();
    let _ = std::fs::write(&release, "");
    assert_eq!(worker.join().unwrap(), None);
    assert!(
        elapsed < Duration::from_millis(500),
        "status reads waited {:?} behind slow pfctl",
        elapsed
    );
}

#[test]
fn decision_ops_wait_for_slow_pfctl_and_return_locked_truth() {
    // Regression (§144): decision operations (is_holding_locked, owner_lost,
    // update_held_allow_networks, gateway_lookup_context_locked, release) must
    // serialize on Guard::state rather than reading stale pre-load snapshots.
    let dir = tempfile::tempdir().unwrap();
    let started = dir.path().join("pf-started");
    let release_gate = dir.path().join("pf-release");
    let extra = format!(
        r#"case "$*" in
    *" -f -")
        if [ -f "$d/slow-once" ]; then
            rm -f "$d/slow-once"
            : > "{}"
            i=0
            while [ ! -f "{}" ] && [ "$i" -lt 200 ]; do
                sleep 0.02
                i=$((i + 1))
            done
        fi ;;
    *"-F rules")
        if [ -f "$d/fail-unload" ]; then exit 1; fi ;;
esac"#,
        started.display(),
        release_gate.display(),
    );
    let tool = write_pfctl_stub(dir.path(), &extra);
    let guard = Arc::new(Guard::new(Settings {
        support_dir: dir.path().to_owned(),
        boot: Some("B1".into()),
        grace: Duration::from_secs(120),
        pfctl: Some(tool.to_string_lossy().into_owned()),
    }));
    guard.owner_attached();
    let holder = guard.new_own_holder();
    let login = Inputs::login("en0", vec!["198.51.100.7".into()], 443);

    // 1. Mid-first-load: snapshot still says not holding, while locked readers
    //    and atomic ops wait and observe the committed login hold.
    std::fs::write(dir.path().join("slow-once"), "").unwrap();
    let g1 = Arc::clone(&guard);
    let h1 = holder.clone();
    let t1 = std::thread::spawn(move || g1.install_login(&h1, &login));
    let wait_start = Instant::now();
    while !started.exists() {
        assert!(wait_start.elapsed() < Duration::from_secs(3));
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!guard.is_holding_snapshot(), "snapshot is still empty mid-first-load");

    let rel = release_gate.clone();
    let unblocker = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(120));
        let _ = std::fs::write(&rel, "");
    });
    // update_held_allow_networks must return login_held = true under state.lock().
    assert!(guard.update_held_allow_networks(&["10.0.0.0/8".into()]));
    assert!(guard.gateway_lookup_context_locked().is_blocked());
    assert!(guard.is_holding_locked());
    assert!(guard.owner_lost(false), "owner_lost must report held=true under lock");
    assert_eq!(t1.join().unwrap(), Ok(()));
    let _ = unblocker.join();

    // 2. release() returns exact still_holding under the same lock.
    std::fs::write(dir.path().join("fail-unload"), "").unwrap();
    assert!(guard.release(Some(&holder), reason::USER), "failed pfctl -F must report still_holding=true");
    std::fs::remove_file(dir.path().join("fail-unload")).unwrap();
    assert!(!guard.release(Some(&holder), reason::USER), "successful pfctl -F must report still_holding=false");
}

#[test]
fn install_login_invalidates_existing_gateway_permits() {
    // Regression (§144): a GatewayPermit claimed before install_login starts
    // must become inactive as soon as install_login runs, and refresh_bootstrap_dns
    // must reject pre-login holds so a racing lookup can never send DNS packets.
    let dir = tempfile::tempdir().unwrap();
    let tool = write_pfctl_stub(dir.path(), "");
    let guard = Arc::new(Guard::new(Settings {
        support_dir: dir.path().to_owned(),
        boot: Some("B1".into()),
        grace: Duration::from_secs(120),
        pfctl: Some(tool.to_string_lossy().into_owned()),
    }));
    guard.owner_attached();
    let permit = crate::dns_forwarder::GatewayPermit::claim().expect("permit claimed");
    assert!(permit.active(), "permit starts active before pre-login block");
    let holder = guard.new_own_holder();
    let login = Inputs::login("en0", vec!["198.51.100.7".into()], 443);
    assert_eq!(guard.install_login(&holder, &login), Ok(()));
    assert!(!permit.active(), "install_login must invalidate previously claimed gateway permits");
    assert!(crate::dns_forwarder::resolve_gateway_with(&permit, "203.0.113.1", &[], "lo0").is_empty());
    assert!(!guard.refresh_bootstrap_dns("en0", &["192.168.1.1".into()]),
        "refresh_bootstrap_dns must reject pre-login holds");
    assert!(!guard.release(Some(&holder), reason::USER));
}

#[test]
fn disable_drop_protection_and_release_suppresses_queued_loads_without_error_and_enable_restores() {
    // Regression (§144.4): turning drop protection off while an engine holds or
    // is about to load PF must atomically mark the current holder suppressed
    // and release PF under the same state lock. Subsequent queued loads for
    // that holder become silent no-ops (no pfctl, no guard.json, no error),
    // crash recovery sees no saved hold, and re-enabling or starting a new
    // protected login restores normal PF loading.
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("pfctl.log");
    let tool = write_pfctl_stub(dir.path(), &format!("printf '%s\\n' \"$*\" >> '{}'\n", log.display()));
    let guard = Arc::new(Guard::new(Settings {
        support_dir: dir.path().to_owned(),
        boot: Some("B1".into()),
        grace: Duration::from_secs(120),
        pfctl: Some(tool.to_string_lossy().into_owned()),
    }));
    guard.owner_attached();
    let holder = guard.new_own_holder();
    let mut inputs = Inputs {
        tunnel_if: "utun5".into(),
        gateway_ips: vec!["198.51.100.7".into()],
        physical_if: "en0".into(),
        allow_networks: vec!["192.168.0.0/16".into()],
        direct_table: true,
        strict_dns: true,
        block_direct: false,
        ..Inputs::default()
    };
    assert_eq!(guard.apply(&holder, false, &inputs), None);
    assert!(guard.is_holding_locked());
    assert!(dir.path().join("guard.json").exists());

    // Single-lock suppress + release.
    assert!(!guard.disable_drop_protection_and_release(reason::USER));
    assert!(!guard.is_holding_locked());
    assert!(!dir.path().join("guard.json").exists());
    let log_after_disable = std::fs::read_to_string(&log).unwrap();

    // Queued engine loads for the same holder must not touch pfctl, must not
    // recreate guard.json, and must not return an error.
    inputs.allow_networks = vec!["10.0.0.0/8".into()];
    assert_eq!(guard.apply(&holder, false, &inputs), None);
    assert!(matches!(guard.set_direct_blocked(&holder, true), DirectToggleOutcome::NoChange));
    assert_eq!(guard.audit_pf(&holder), None);
    let login = Inputs::login("en0", vec!["198.51.100.7".into()], 443);
    assert_eq!(guard.install_and_verify_login(&holder, &login), Ok(false));
    assert!(!guard.is_holding_locked());
    assert!(!dir.path().join("guard.json").exists());
    assert_eq!(std::fs::read_to_string(&log).unwrap(), log_after_disable,
        "suppressed holder must not invoke pfctl after disable_drop_protection_and_release");

    // Simulate background-service crash + restart adoption: must not adopt any hold.
    let restarted = Arc::new(Guard::new(Settings {
        support_dir: dir.path().to_owned(),
        boot: Some("B1".into()),
        grace: Duration::from_secs(120),
        pfctl: Some(tool.to_string_lossy().into_owned()),
    }));
    restarted.adopt_at_start();
    assert!(!restarted.is_holding_locked(), "crash restart after drop-protection off must not adopt a ghost hold");

    // Legitimate entry 1: re-enabling drop protection restores PF loading for the same holder.
    guard.enable_drop_protection();
    assert_eq!(guard.apply(&holder, false, &inputs), None);
    assert!(guard.is_holding_locked());
    assert!(!guard.disable_drop_protection_and_release(reason::USER));

    // Legitimate entry 2: a fresh protected login holder (own:2 > suppressed own:1)
    // is never blocked by an earlier engine's drop-off suppression.
    let next_holder = guard.new_own_holder();
    assert_eq!(guard.install_login(&next_holder, &login), Ok(()));
    assert!(guard.is_holding_locked());
    assert!(!guard.release(None, reason::USER));
}

#[test]
fn transient_pfctl_info_error_preserves_token_and_guard_persists_before_load() {
    // Regression (§145.3, found by C-02 & C-03):
    // 1. guard.json must already exist on disk BEFORE `pfctl -f -` executes so
    //    a crash mid-load adopts protection + token instead of flushing via startup-no-record.
    // 2. A transient `pfctl -s info` failure must NOT drop `self.token` or erase
    //    `record.token`, so disconnect still returns `-X <token>`.
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("pfctl.log");
    let guard_path = dir.path().join("guard.json");
    let saw_guard_before_load = dir.path().join("saw-guard");
    let fail_info = dir.path().join("fail-info");
    std::fs::write(&fail_info, "").unwrap();
    let tool = write_pfctl_stub(
        dir.path(),
        &format!(
            "printf '%s\\n' \"$*\" >> '{}'\n\
             case \"$*\" in\n\
               *\" -f -\"*) [ -f '{}' ] && echo yes > '{}' ;;\n\
               \"-s info\") [ -f '{}' ] && exit 1 ;;\n\
             esac\n",
            log.display(),
            guard_path.display(),
            saw_guard_before_load.display(),
            fail_info.display()
        ),
    );
    let guard = Arc::new(Guard::new(Settings {
        support_dir: dir.path().to_owned(),
        boot: Some("B1".into()),
        grace: Duration::from_secs(120),
        pfctl: Some(tool.to_string_lossy().into_owned()),
    }));
    guard.owner_attached();
    let holder = guard.new_own_holder();
    let inputs = Inputs {
        tunnel_if: "utun5".into(),
        gateway_ips: vec!["198.51.100.7".into()],
        physical_if: "en0".into(),
        allow_networks: vec!["192.168.0.0/16".into()],
        ..Inputs::default()
    };
    // First apply fails confirm_active because `pfctl -s info` exited 1,
    // yet guard.json was written before `-f -` AND token 10001 must be preserved.
    assert!(guard.apply(&holder, false, &inputs).is_some());
    assert!(saw_guard_before_load.exists(), "guard.json must be persisted before pfctl -f - runs");
    let saved = std::fs::read_to_string(&guard_path).unwrap();
    assert!(saved.contains("42"), "transient pfctl -s info failure must not erase saved token: {saved}");

    // On release, `-X 42` MUST be invoked (no leaked kernel PF enable reference).
    let _ = std::fs::remove_file(&fail_info);
    assert!(!guard.release(None, reason::USER));
    let logged = std::fs::read_to_string(&log).unwrap();
    assert!(logged.contains("-X 42"), "release must return preserved PF token: {logged}");
}

#[test]
fn persist_failure_still_loads_pf_rules_and_surfaces_notice() {
    // Regression (§145.3 #B.1): if guard.json cannot be persisted (disk full /
    // EACCES / EISDIR), PF rules MUST still be loaded and confirmed active, and
    // a panel notice must be surfaced until a later persist or release clears it.
    let dir = tempfile::tempdir().unwrap();
    let tool = write_pfctl_stub(dir.path(), "");
    let blocker = dir.path().join("guard.json.tmp");
    std::fs::create_dir(&blocker).unwrap(); // fails write with EISDIR even as root
    let guard = Arc::new(Guard::new(Settings {
        support_dir: dir.path().to_owned(),
        boot: Some("B1".into()),
        grace: Duration::from_secs(120),
        pfctl: Some(tool.to_string_lossy().into_owned()),
    }));
    guard.owner_attached();
    let holder = guard.new_own_holder();
    let inputs = Inputs {
        tunnel_if: "utun5".into(),
        gateway_ips: vec!["198.51.100.7".into()],
        physical_if: "en0".into(),
        allow_networks: vec!["192.168.0.0/16".into()],
        ..Inputs::default()
    };
    assert_eq!(guard.apply(&holder, false, &inputs), None, "persist failure must not skip PF loading");
    assert!(guard.is_holding_locked() && guard.is_blocking_own_snapshot());
    assert!(std::fs::read_to_string(dir.path().join("rules")).unwrap().contains("block drop out quick all"));
    assert_eq!(guard.old_state_notice().as_deref(), Some(PERSIST_NOTICE));

    // Once writable again, the next persist clears the notice and writes guard.json cleanly.
    std::fs::remove_dir(&blocker).unwrap();
    assert_eq!(guard.apply(&holder, false, &inputs), None);
    assert_eq!(guard.old_state_notice(), None);
    assert!(dir.path().join("guard.json").is_file());
    assert!(!guard.release(None, reason::USER));
}

#[test]
fn release_invalidates_record_before_unloading_pf_so_crash_stays_open() {
    // Regression (§145.3 #B.2): release_locked must remove guard.json BEFORE
    // running `pfctl -F rules` so a kill at any point between the two leaves
    // the network open on restart; if live `pfctl -F rules` fails without a
    // crash, guard.json is re-persisted so state stays truthful.
    let dir = tempfile::tempdir().unwrap();
    let guard_path = dir.path().join("guard.json");
    let gone_before_flush = dir.path().join("gone-before-flush");
    let fail_flush = dir.path().join("fail-flush");
    let log = dir.path().join("pfctl-release.log");
    let tool = write_pfctl_stub(
        dir.path(),
        &format!(
            "printf '%s\\n' \"$*\" >> '{}'\n\
             case \"$*\" in\n\
               *\"-F rules\"*)\n\
                 [ ! -f '{}' ] && echo yes > '{}'\n\
                 [ -f '{}' ] && exit 1 ;;\n\
             esac\n",
            log.display(),
            guard_path.display(),
            gone_before_flush.display(),
            fail_flush.display()
        ),
    );
    let settings = || Settings {
        support_dir: dir.path().to_owned(),
        boot: Some("B1".into()),
        grace: Duration::from_secs(120),
        pfctl: Some(tool.to_string_lossy().into_owned()),
    };
    let guard = Arc::new(Guard::new(settings()));
    guard.owner_attached();
    let holder = guard.new_own_holder();
    let inputs = Inputs {
        tunnel_if: "utun5".into(),
        gateway_ips: vec!["198.51.100.7".into()],
        physical_if: "en0".into(),
        ..Inputs::default()
    };
    assert_eq!(guard.apply(&holder, false, &inputs), None);
    assert!(guard_path.is_file());

    // Live `-F rules` failure: guard.json was removed before `-F`, then re-persisted on error.
    std::fs::write(&fail_flush, "").unwrap();
    assert!(guard.release(Some(&holder), reason::USER), "failed flush keeps holding");
    assert!(gone_before_flush.exists(), "guard.json must be removed before pfctl -F rules runs");
    assert!(guard_path.is_file(), "live flush failure must re-persist guard.json");

    // Simulate SIGKILL right after guard.json removal, BEFORE `pfctl -F rules` ran:
    // rules still exist in kernel, guard.json is absent, pf-release-token holds 42 ->
    // restart must flush open AND return token 42!
    std::fs::remove_file(&fail_flush).unwrap();
    let _ = std::fs::remove_file(&log);
    std::fs::write(dir.path().join("pf-release-token"), "42").unwrap();
    std::fs::remove_file(&guard_path).unwrap();
    let restarted = Arc::new(Guard::new(settings()));
    restarted.adopt_at_start();
    assert!(!restarted.is_holding_locked());
    assert!(!restarted.is_blocking_own_snapshot());
    assert!(std::fs::read_to_string(dir.path().join("rules")).unwrap().is_empty(),
        "crash between record removal and PF flush must leave network open on restart");
    assert!(std::fs::read_to_string(&log).unwrap().contains("-X 42"),
        "crash between record removal and PF flush must still return PF token via pf-release-token");
    assert!(!dir.path().join("pf-release-token").exists(),
        "pf-release-token must be cleaned up once returned");

    // Normal release after re-apply: guard.json removed before flush and stays absent.
    let _ = std::fs::remove_file(&gone_before_flush);
    assert_eq!(guard.apply(&holder, false, &inputs), None);
    assert!(!guard.release(Some(&holder), reason::USER));
    assert!(gone_before_flush.exists());
    assert!(!guard_path.exists());
}

#[test]
fn crash_after_persist_before_pf_load_adopts_blocking_and_respects_grace() {
    // Regression (§145.3 #B.3): if the daemon is killed after guard.json is
    // persisted and before `pfctl -f -` loads rules (even for a plain blocking
    // hold with connected=false and direct_table=false), adopt_at_start MUST
    // install the blocking rules AND release them once the grace period expires.
    let dir = tempfile::tempdir().unwrap();
    let tool = write_pfctl_stub(dir.path(), "");
    std::fs::write(dir.path().join("rules"), "").unwrap(); // kernel anchor still empty
    let saved = Record {
        boot_session: "B1".into(),
        token: Some("42".into()),
        holder: "own:1".into(),
        connected: false,
        inputs: Inputs {
            tunnel_if: "utun5".into(),
            gateway_ips: vec!["198.51.100.7".into()],
            physical_if: "en0".into(),
            allow_networks: vec!["192.168.0.0/16".into()],
            ..Inputs::default()
        },
        direct: None,
    };
    std::fs::write(dir.path().join("guard.json"), serde_json::to_vec(&saved).unwrap()).unwrap();

    let expired = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let guard = Arc::new(Guard::new(Settings {
        support_dir: dir.path().to_owned(),
        boot: Some("B1".into()),
        grace: Duration::from_millis(150),
        pfctl: Some(tool.to_string_lossy().into_owned()),
    }));
    let g_hook = Arc::clone(&guard);
    let e_hook = Arc::clone(&expired);
    guard.set_on_grace_expired(Arc::new(move || {
        g_hook.release(None, reason::APP_GONE);
        e_hook.store(true, std::sync::atomic::Ordering::SeqCst);
    }));
    guard.adopt_at_start();

    assert!(guard.is_holding_locked() && guard.is_blocking_own_snapshot());
    let loaded_rules = std::fs::read_to_string(dir.path().join("rules")).unwrap();
    assert!(loaded_rules.contains("block drop out quick all"),
        "adopt_at_start must install blocking rules even when anchor was empty: {loaded_rules}");

    // Without an attached App, the grace timer must release the hold (never stuck forever).
    let deadline = Instant::now() + Duration::from_secs(3);
    while !expired.load(std::sync::atomic::Ordering::SeqCst) {
        assert!(Instant::now() < deadline, "grace period did not release adopted hold");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(!guard.is_holding_locked() && !guard.is_blocking_own_snapshot());
    assert!(std::fs::read_to_string(dir.path().join("rules")).unwrap().is_empty());
    assert!(!dir.path().join("guard.json").exists());
}

#[test]
fn crash_after_reload_persist_before_pf_load_adopts_complete_new_rules() {
    // Regression (§145.3 #B.4): when switching servers or allowlists writes the
    // new guard.json and the daemon is killed before the new `pfctl -f -` runs,
    // adopt_at_start must load the complete new rule set with zero stale old rules.
    let dir = tempfile::tempdir().unwrap();
    let guard_path = dir.path().join("guard.json");
    let snap_path = dir.path().join("guard-mid-reload.json");
    let capture_next = dir.path().join("capture-next");
    let tool = write_pfctl_stub(
        dir.path(),
        &format!(
            "case \"$*\" in\n\
               *\" -f -\"*)\n\
                 if [ -f '{}' ]; then\n\
                   rm -f '{}'\n\
                   cp '{}' '{}'\n\
                   exit 1\n\
                 fi ;;\n\
             esac\n",
            capture_next.display(),
            capture_next.display(),
            guard_path.display(),
            snap_path.display(),
        ),
    );
    let settings = || Settings {
        support_dir: dir.path().to_owned(),
        boot: Some("B1".into()),
        grace: Duration::from_secs(120),
        pfctl: Some(tool.to_string_lossy().into_owned()),
    };
    let guard = Arc::new(Guard::new(settings()));
    guard.owner_attached();
    let holder = guard.new_own_holder();
    let server_a = Inputs {
        tunnel_if: "utun5".into(),
        gateway_ips: vec!["198.51.100.1".into()],
        physical_if: "en0".into(),
        allow_networks: vec!["10.10.0.0/16".into()],
        ..Inputs::default()
    };
    assert_eq!(guard.apply(&holder, false, &server_a), None);

    // Reload to Server B + Allowlist B; capture guard.json right before `-f -`
    // executes (leaving Server A rules in kernel), then simulate crash restart.
    let server_b = Inputs {
        tunnel_if: "utun6".into(),
        gateway_ips: vec!["203.0.113.2".into()],
        physical_if: "en0".into(),
        allow_networks: vec!["10.20.0.0/16".into()],
        ..Inputs::default()
    };
    std::fs::write(&capture_next, "").unwrap();
    let _ = guard.apply(&holder, false, &server_b);
    assert!(snap_path.is_file(), "new guard.json must be written before pfctl -f -");
    std::fs::copy(&snap_path, &guard_path).unwrap();
    assert!(std::fs::read_to_string(dir.path().join("rules")).unwrap().contains("198.51.100.1"),
        "kernel anchor still held Server A at crash instant");

    let restarted = Arc::new(Guard::new(settings()));
    restarted.adopt_at_start();
    restarted.owner_attached();
    let adopted = std::fs::read_to_string(dir.path().join("rules")).unwrap();
    assert!(adopted.contains("203.0.113.2") && adopted.contains("10.20.0.0/16"),
        "restarted guard must load complete new rules: {adopted}");
    assert!(!adopted.contains("198.51.100.1") && !adopted.contains("10.10.0.0/16"),
        "restarted guard must not keep stale Server A rules: {adopted}");
    assert!(!restarted.release(None, reason::USER));
}

#[test]
fn atomic_write_and_truncated_guard_json_recovers_cleanly() {
    // Regression (§145.3 #B.5): writes leave no temp file behind, and a
    // half-written/truncated guard.json is removed and flushed open at start.
    let dir = tempfile::tempdir().unwrap();
    let tool = write_pfctl_stub(dir.path(), "");
    let settings = || Settings {
        support_dir: dir.path().to_owned(),
        boot: Some("B1".into()),
        grace: Duration::from_secs(120),
        pfctl: Some(tool.to_string_lossy().into_owned()),
    };
    let guard = Arc::new(Guard::new(settings()));
    guard.owner_attached();
    let holder = guard.new_own_holder();
    let inputs = Inputs {
        tunnel_if: "utun5".into(),
        gateway_ips: vec!["198.51.100.7".into()],
        physical_if: "en0".into(),
        ..Inputs::default()
    };
    assert_eq!(guard.apply(&holder, false, &inputs), None);
    assert!(dir.path().join("guard.json").is_file());
    assert!(!dir.path().join("guard.json.tmp").exists(), "atomic write must leave no .tmp file");

    // Corrupt / truncate guard.json on disk while kernel still holds rules.
    std::fs::write(dir.path().join("guard.json"), r#"{"bootSession":"B1","token":"42","ho"#).unwrap();
    let restarted = Arc::new(Guard::new(settings()));
    restarted.adopt_at_start();
    assert!(!restarted.is_holding_locked());
    assert!(!dir.path().join("guard.json").exists(), "truncated guard.json must be removed");
    assert!(std::fs::read_to_string(dir.path().join("rules")).unwrap().is_empty(),
        "corrupt guard.json must flush anchor via startup-no-record");
}

#[test]
fn unknown_pf_status_reports_unconfirmed_keeps_hold_and_recovers_fast() {
    // Regression (§145.3 #A): when rules are loaded but `pfctl -s info` stays
    // unreadable (PfStatus::Unknown):
    // 1. `is_holding_snapshot` and `is_blocking_own_snapshot` MUST stay true so
    //    the panel keeps the restore-direct escape hatch and `status` / `wait`
    //    never falsely claim direct.
    // 2. `is_confirmed_snapshot` MUST be false so UI/CLI say "正在确认" instead
    //    of "已拦住".
    // 3. Engine retries back off exponentially up to 60 s (never 1/s spin).
    // 4. Even while `pfctl -s info` is STILL failing, releasing recovers direct
    //    cleanly well within 5 s and clears `is_holding_snapshot`.
    let dir = tempfile::tempdir().unwrap();
    let fail_info = dir.path().join("fail-info");
    std::fs::write(&fail_info, "").unwrap();
    let tool = write_pfctl_stub(
        dir.path(),
        &format!("case \"$*\" in \"-s info\") [ -f '{}' ] && exit 1 ;; esac\n", fail_info.display()),
    );
    let guard = Arc::new(Guard::new(Settings {
        support_dir: dir.path().to_owned(),
        boot: Some("B1".into()),
        grace: Duration::from_secs(120),
        pfctl: Some(tool.to_string_lossy().into_owned()),
    }));
    guard.owner_attached();
    let holder = guard.new_own_holder();
    let inputs = Inputs {
        tunnel_if: "utun5".into(),
        gateway_ips: vec!["198.51.100.7".into()],
        physical_if: "en0".into(),
        ..Inputs::default()
    };

    assert_eq!(guard.apply(&holder, false, &inputs).as_deref(), Some(UNCONFIRMED_ERROR));
    assert!(guard.is_holding_snapshot(), "unconfirmed hold must still report holding so restore-direct stays available");
    assert!(guard.is_blocking_own_snapshot(), "unconfirmed hold must still report blocking so status never says direct");
    assert!(!guard.is_confirmed_snapshot(), "unconfirmed PF status must mark confirmed=false so UI/CLI show 正在确认");
    assert!(guard.is_holding_locked(), "locked record stays intact for release and crash recovery");

    // Verify engine retry backoff is strictly increasing and capped at 60 s (never 1/s spin).
    let pauses: Vec<u64> = (1..=8).map(|n| crate::oc_engine::Repair::pause(n).as_secs()).collect();
    assert_eq!(pauses, vec![1, 2, 4, 8, 16, 32, 60, 60]);

    // While `pfctl -s info` is STILL failing, clicking restore-direct / release
    // must flush PF and restore direct well within 5 s.
    let t0 = Instant::now();
    assert!(!guard.release(Some(&holder), reason::USER));
    assert!(t0.elapsed() < Duration::from_secs(5), "release took {:?}", t0.elapsed());
    assert!(!guard.is_holding_snapshot() && guard.is_confirmed_snapshot());
    assert!(std::fs::read_to_string(dir.path().join("rules")).unwrap().is_empty());

    // Re-apply under failing `-s info`, then recover `-s info`: audit confirms active.
    assert_eq!(guard.apply(&holder, false, &inputs).as_deref(), Some(UNCONFIRMED_ERROR));
    assert!(!guard.is_confirmed_snapshot());
    std::fs::remove_file(&fail_info).unwrap();
    assert_eq!(guard.audit_pf(&holder), None);
    assert!(guard.is_blocking_own_snapshot() && guard.is_holding_snapshot() && guard.is_confirmed_snapshot());
    assert!(!guard.release(None, reason::USER));
}

#[test]
fn rollback_after_failed_load_preserves_newly_acquired_token() {
    // Regression (§145.3): if a reload runs `acquire_enable` (replacing a stale
    // token after external `pfctl -d` with a fresh token) and the subsequent
    // `pfctl -f -` fails, rolling back `guard.json` to the prior record MUST
    // stamp the new token onto the rolled-back record rather than restoring
    // the stale token.
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("pfctl.log");
    let disabled = dir.path().join("disabled");
    let fail_load = dir.path().join("fail-load");
    let tool = dir.path().join("pfctl-stub");
    std::fs::write(&tool, format!(r#"#!/bin/sh
d=$(dirname "$0")
printf '%s\n' "$*" >> '{}'
case "$*" in
    -E)
        n=$(( $(cat "$d/tok" 2>/dev/null || echo 0) + 1 ))
        echo "$n" > "$d/tok"
        rm -f '{}'
        echo "Token : 100$n" >&2 ;;
    '-s info')
        if [ -f '{}' ]; then echo 'Status: Disabled'; else echo 'Status: Enabled'; fi ;;
    '-a com.apple/300.AlwaysConnect -s rules')
        [ -f "$d/rules" ] && cat "$d/rules" ;;
    *" -f -")
        [ -f '{}' ] && exit 1
        cat > "$d/rules" ;;
    *"-F rules") : > "$d/rules" ;;
esac
"#, log.display(), disabled.display(), disabled.display(), fail_load.display())).unwrap();
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o700)).unwrap();

    let guard = Arc::new(Guard::new(Settings {
        support_dir: dir.path().to_owned(),
        boot: Some("B1".into()),
        grace: Duration::from_secs(120),
        pfctl: Some(tool.to_string_lossy().into_owned()),
    }));
    guard.owner_attached();
    let holder = guard.new_own_holder();
    let inputs_a = Inputs {
        tunnel_if: "utun5".into(),
        gateway_ips: vec!["198.51.100.1".into()],
        physical_if: "en0".into(),
        ..Inputs::default()
    };
    assert_eq!(guard.apply(&holder, false, &inputs_a), None);
    assert_eq!(guard.held_record_snapshot().unwrap().token.as_deref(), Some("1001"));

    // External `pfctl -d` invalidates 1001; next reload gets fresh 1002 via `-E`,
    // then `pfctl -f -` fails -> rolled-back record + guard.json MUST carry 1002!
    std::fs::write(&disabled, "").unwrap();
    std::fs::write(&fail_load, "").unwrap();
    let inputs_b = Inputs {
        tunnel_if: "utun6".into(),
        gateway_ips: vec!["203.0.113.2".into()],
        physical_if: "en0".into(),
        ..Inputs::default()
    };
    assert!(guard.apply(&holder, false, &inputs_b).is_some());
    assert_eq!(guard.held_record_snapshot().unwrap().token.as_deref(), Some("1002"));
    let saved = std::fs::read_to_string(dir.path().join("guard.json")).unwrap();
    assert!(saved.contains("\"1002\""), "rolled-back guard.json must store fresh token 1002: {saved}");
    assert!(!saved.contains("\"1001\""), "rolled-back guard.json must not revert to stale token 1001: {saved}");

    // Release returns the fresh token 1002 cleanly.
    std::fs::remove_file(&fail_load).unwrap();
    assert!(!guard.release(Some(&holder), reason::USER));
    assert!(std::fs::read_to_string(&log).unwrap().contains("-X 1002"));
}

#[test]
fn failed_token_release_retains_and_reuses_token_without_duplicate_enable() {
    // Regression (§145.3 #C): if `pfctl -X <token>` fails on release, `Pfctl`
    // retains the token; the next enable MUST reuse it without running a second
    // `pfctl -E` (which would leak the old kernel token), and a later release
    // returns `-X <token>` cleanly.
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("pfctl.log");
    let fail_x = dir.path().join("fail-x");
    let tool = write_pfctl_stub(
        dir.path(),
        &format!(
            "printf '%s\\n' \"$*\" >> '{}'\n\
             case \"$*\" in\n\
               \"-X \"*) [ -f '{}' ] && exit 1 ;;\n\
             esac\n",
            log.display(),
            fail_x.display(),
        ),
    );
    let guard = Arc::new(Guard::new(Settings {
        support_dir: dir.path().to_owned(),
        boot: Some("B1".into()),
        grace: Duration::from_secs(120),
        pfctl: Some(tool.to_string_lossy().into_owned()),
    }));
    guard.owner_attached();
    let holder = guard.new_own_holder();
    let inputs = Inputs {
        tunnel_if: "utun5".into(),
        gateway_ips: vec!["198.51.100.7".into()],
        physical_if: "en0".into(),
        ..Inputs::default()
    };

    assert_eq!(guard.apply(&holder, false, &inputs), None);
    std::fs::write(&fail_x, "").unwrap();
    assert!(!guard.release(Some(&holder), reason::USER));

    // Next apply MUST reuse retained token 42 without calling a second `-E`.
    assert_eq!(guard.apply(&holder, false, &inputs), None);
    let calls = std::fs::read_to_string(&log).unwrap();
    let enable_count = calls.lines().filter(|l| *l == "-E").count();
    assert_eq!(enable_count, 1, "retained token must be reused without a duplicate -E: {calls}");
    assert_eq!(guard.held_record_snapshot().unwrap().token.as_deref(), Some("42"));

    // Once `-X` recovers, release returns the retained token cleanly.
    std::fs::remove_file(&fail_x).unwrap();
    assert!(!guard.release(Some(&holder), reason::USER));
    let calls = std::fs::read_to_string(&log).unwrap();
    let x_count = calls.lines().filter(|l| *l == "-X 42").count();
    assert!(x_count >= 2, "release must retry -X 42 after earlier failure: {calls}");
}

#[test]
fn owner_lost_withdraws_negotiated_dtls_flow_and_starts_grace() {
    // When the App disappears while a temporary DTLS bootstrap hole is open
    // on the login policy, owner_lost must withdraw negotiated_flow immediately
    // so the UDP hole does not stay open during the grace window.
    let dir = tempfile::tempdir().unwrap();
    let tool = write_pfctl_stub(dir.path(), "");
    let guard = Arc::new(Guard::new(Settings {
        support_dir: dir.path().to_owned(),
        boot: Some("B1".into()),
        grace: Duration::from_secs(120),
        pfctl: Some(tool.to_string_lossy().into_owned()),
    }));
    guard.owner_attached();
    let holder = guard.new_own_holder();
    let login = Inputs::login("en0", vec!["198.51.100.7".into()], 443);
    assert_eq!(guard.install_login(&holder, &login), Ok(()));

    let flow = crate::relay::DatagramFlow {
        listener: 45001,
        source: std::net::SocketAddrV4::new(std::net::Ipv4Addr::new(192, 0, 2, 10), 54321),
        peer: std::net::SocketAddrV4::new(std::net::Ipv4Addr::new(198, 51, 100, 7), 443),
        interface: "en0".into(),
    };
    assert!(guard.allow_login_flow(&holder, &flow));
    assert_eq!(
        guard.held_record_snapshot().and_then(|r| r.inputs.negotiated_flow),
        Some(flow.clone())
    );
    // Repeated allow_login_flow with the exact same flow is an idempotent no-op.
    assert!(guard.allow_login_flow(&holder, &flow));

    // App crashes / disconnects: negotiated_flow must be removed before holding grace.
    assert!(guard.owner_lost(false));
    assert_eq!(
        guard.held_record_snapshot().and_then(|r| r.inputs.negotiated_flow),
        None,
        "owner_lost must withdraw temporary DTLS flow immediately"
    );
    // Without an attached owner, re-opening a DTLS bootstrap flow is refused.
    assert!(!guard.allow_login_flow(&holder, &flow));
    assert!(!guard.release(None, reason::USER));
}

#[test]
fn flush_direct_and_refresh_proxy_interface_reload_pf_state() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("pfctl.log");
    let tool = write_pfctl_stub(dir.path(), &format!("printf '%s\\n' \"$*\" >> '{}'\n", log.display()));
    let guard = Arc::new(Guard::new(Settings {
        support_dir: dir.path().to_owned(),
        boot: Some("B1".into()),
        grace: Duration::from_secs(120),
        pfctl: Some(tool.to_string_lossy().into_owned()),
    }));
    guard.owner_attached();
    // With no active hold, refresh_proxy_interface is a successful no-op.
    assert!(guard.refresh_proxy_interface());

    let holder = guard.new_own_holder();
    let inputs = Inputs {
        tunnel_if: "utun5".into(),
        gateway_ips: vec!["198.51.100.7".into()],
        physical_if: "en0".into(),
        allow_networks: vec!["192.168.0.0/16".into()],
        direct_table: true,
        strict_dns: true,
        ..Inputs::default()
    };
    assert_eq!(guard.apply(&holder, true, &inputs), None);
    assert!(guard.add_direct(&["203.0.113.5".into()]));
    assert_eq!(guard.direct_addresses_snapshot(), vec!["203.0.113.5".to_string()]);

    let loads_before = std::fs::read_to_string(dir.path().join("loads")).unwrap().lines().count();
    assert!(guard.refresh_proxy_interface());
    let loads_after = std::fs::read_to_string(dir.path().join("loads")).unwrap().lines().count();
    assert!(loads_after > loads_before, "refresh_proxy_interface must reload the active anchor");

    guard.flush_direct();
    assert!(guard.direct_addresses_snapshot().is_empty());
    let pf_log = std::fs::read_to_string(&log).unwrap();
    assert!(pf_log.contains("-T flush"), "flush_direct must flush pf direct table: {pf_log}");
    assert!(!guard.release(None, reason::USER));
}

#[test]
fn guard_helpers_snapshots_and_locked_decisions_cover_all_boundaries() {
    // 1. Inputs::login, Record::blocks_own, GatewayLookupContext, log_entry, is_cidr, Pfctl helpers.
    let login = Inputs::login("en0", vec!["198.51.100.7".into()], 443);
    assert!(login.strict_dns, "Inputs::login must enable strict_dns");
    assert_eq!(login.login_port, Some(443));
    let login_rules = text(false, &login).expect("login rules");
    assert!(login_rules.contains("port 53"), "login rules must block port 53: {login_rules}");

    let rec_conn = Record { boot_session: "B1".into(), token: None, holder: "own:1".into(), connected: true, inputs: login.clone(), direct: None };
    let rec_blk = Record { connected: false, ..rec_conn.clone() };
    assert!(!rec_conn.blocks_own());
    assert!(rec_blk.blocks_own());

    assert!(!GatewayLookupContext::disabled().is_blocked());
    assert!(!GatewayLookupContext::allowed(None).is_blocked());
    assert!(GatewayLookupContext::blocked().is_blocked());

    let entry = log_entry(1_700_000_000, "guard-line");
    assert!(entry.contains("guard-line") && entry.ends_with('\n'));
    let multi = log_entry(1_700_000_000, "a\nb");
    assert!(multi.contains("a\nb\n"));

    for ok in ["10.0.0.0/8", "192.168.1.1/32", "0.0.0.0/0", "255.255.255.255/32"] {
        assert!(is_cidr(ok), "expected valid CIDR: {ok}");
    }
    for bad in ["10.0.0.0/33", "10.0.0.0", "256.0.0.1/24", "10.0.0/24", "10.0.0.1/24/1", "2001:db8::/32", ""] {
        assert!(!is_cidr(bad), "expected invalid CIDR: {bad}");
    }

    assert!(!Pfctl::has_active_rules(""));
    assert!(!Pfctl::has_active_rules("# comment only\n   \n# second\n"));
    assert!(Pfctl::has_active_rules("# comment\nblock drop out quick all\n"));

    let dir = tempfile::tempdir().unwrap();
    let enabled_tool = write_pfctl_stub(dir.path(), "");
    let disabled_dir = tempfile::tempdir().unwrap();
    let disabled_tool = write_pfctl_stub(disabled_dir.path(), "if [ \"$*\" = \"-s info\" ]; then echo \"Status: Disabled\"; exit 0; fi\n");
    let unknown_dir = tempfile::tempdir().unwrap();
    let unknown_tool = write_pfctl_stub(unknown_dir.path(), "if [ \"$*\" = \"-s info\" ]; then echo \"mystery\"; exit 0; fi\n");
    let pf_en = Pfctl { path: Some(enabled_tool.to_string_lossy().into_owned()), token: None, bounded_load_attempts: 0, audit_child_timed_out: std::cell::Cell::new(false) };
    let pf_dis = Pfctl { path: Some(disabled_tool.to_string_lossy().into_owned()), token: None, bounded_load_attempts: 0, audit_child_timed_out: std::cell::Cell::new(false) };
    let pf_unk = Pfctl { path: Some(unknown_tool.to_string_lossy().into_owned()), token: None, bounded_load_attempts: 0, audit_child_timed_out: std::cell::Cell::new(false) };
    assert_eq!(pf_en.pf_status_before(Instant::now() + Duration::from_secs(2)), PfStatus::Enabled);
    assert_eq!(pf_dis.pf_status_before(Instant::now() + Duration::from_secs(2)), PfStatus::Disabled);
    assert_eq!(pf_unk.pf_status_before(Instant::now() + Duration::from_secs(2)), PfStatus::Unknown);

    // 2. Snapshot readers when idle vs connected vs blocking, plus wrong-holder release guard.
    let guard = Arc::new(Guard::new(Settings {
        support_dir: dir.path().to_owned(),
        boot: Some("B1".into()),
        grace: Duration::from_secs(120),
        pfctl: Some(enabled_tool.to_string_lossy().into_owned()),
    }));
    guard.owner_attached();
    assert!(!guard.is_blocking_own_snapshot());
    assert!(guard.held_snapshot().is_none());
    assert!(guard.expected_rules_snapshot().is_none());
    assert!(guard.direct_addresses_snapshot().is_empty());
    assert_eq!(guard.direct_gate_state_locked("own:1"), (false, vec![]));
    assert!(!guard.gateway_lookup_context_locked().is_blocked());
    assert!(guard.gateway_lookup_context_locked().context.is_none());
    assert!(!guard.update_held_allow_networks(&["10.0.0.0/8".into()]));
    assert!(guard.refresh_bootstrap_dns("en0", &["192.168.1.1".into()]));
    assert!(matches!(guard.set_direct_blocked("cisco", true), DirectToggleOutcome::NoRecord));
    assert!(matches!(guard.set_direct_blocked("own:1", true), DirectToggleOutcome::NoChange));
    assert!(matches!(guard.take_over_held_set("own:1", true, None, vec![]), TakeOverOutcome::None));

    // Advance generation twice via supersede_own_holders (kills += 1 -> *= 1).
    guard.supersede_own_holders();
    guard.supersede_own_holders();
    let h1 = guard.new_own_holder();
    assert_eq!(h1, "own:3");
    guard.own_engine_started(&h1);

    let tunnel = Inputs {
        tunnel_if: "utun5".into(),
        gateway_ips: vec!["198.51.100.7".into()],
        physical_if: "en0".into(),
        allow_networks: vec!["192.168.0.0/16".into()],
        local_dns_servers: vec!["192.168.1.1".into()],
        direct_table: true,
        strict_dns: true,
        block_direct: false,
        ..Inputs::default()
    };
    assert_eq!(guard.apply(&h1, true, &tunnel), None);
    assert!(guard.add_direct(&["203.0.113.9".into()]));
    assert!(!guard.is_blocking_own_snapshot(), "connected hold is not blocking own");
    assert_eq!(guard.held_snapshot().map(|(h, _)| h), Some(h1.clone()));
    assert!(guard.expected_rules_snapshot().is_some_and(|r| r.contains("utun5")));
    assert_eq!(guard.direct_addresses_snapshot(), vec!["203.0.113.9".to_string()]);
    assert_eq!(guard.direct_gate_state_locked(&h1), (true, vec!["203.0.113.9".to_string()]));
    assert_eq!(guard.direct_gate_state_locked("own:99"), (false, vec!["203.0.113.9".to_string()]));

    // Gateway lookup context: active own holder returns allowed(Some(inputs)).
    let ctx = guard.gateway_lookup_context_locked();
    assert!(!ctx.is_blocked());
    assert_eq!(ctx.context.as_ref().map(|i| i.tunnel_if.as_str()), Some("utun5"));

    // refresh_bootstrap_dns while active_own matches returns true only if physical & servers match.
    assert!(guard.refresh_bootstrap_dns("en0", &["192.168.1.1".into()]));
    assert!(!guard.refresh_bootstrap_dns("en0", &["192.168.1.2".into()]));

    // update_held_allow_networks updates tunnel hold and returns false (not login hold).
    assert!(!guard.update_held_allow_networks(&["192.168.0.0/16".into()]));
    assert!(!guard.update_held_allow_networks(&["10.0.0.0/8".into()]));
    assert_eq!(guard.held_snapshot().unwrap().1.allow_networks, vec!["10.0.0.0/8".to_string()]);

    // Wrong non-stale holder cannot release or toggle direct_blocked.
    assert!(guard.release(Some("cisco"), reason::USER), "wrong holder must not release");
    assert!(matches!(guard.set_direct_blocked("cisco", true), DirectToggleOutcome::OtherHolder));
    assert!(matches!(guard.set_direct_blocked(&h1, false), DirectToggleOutcome::NoChange));
    assert!(matches!(guard.set_direct_blocked(&h1, true), DirectToggleOutcome::Applied(None)));
    assert_eq!(guard.direct_gate_state_locked(&h1).0, false);
    assert!(guard.is_blocking_own_snapshot(), "blocking hold must report is_blocking_own_snapshot=true");

    // Supersede h1: stale holder cannot take over, refresh_bootstrap_dns updates physical+servers,
    // and a new holder can take over or release on drop_protection=false.
    guard.supersede_own_holders();
    assert!(guard.gateway_lookup_context_locked().context.is_none());
    assert!(guard.refresh_bootstrap_dns("en1", &["192.168.2.1".into()]));
    assert_eq!(guard.held_snapshot().unwrap().1.physical_if, "en1");
    assert!(matches!(guard.take_over_held_set(&h1, true, None, vec![]), TakeOverOutcome::None));

    let h2 = guard.new_own_holder();
    match guard.take_over_held_set(&h2, true, Some("198.51.100.8"), vec!["10.1.0.0/16".into()]) {
        TakeOverOutcome::TakenOver { prior_holder, tunnel_if, gateway_ips, error } => {
            assert_eq!(prior_holder, h1);
            assert_eq!(tunnel_if, "utun5");
            assert_eq!(gateway_ips, vec!["198.51.100.8".to_string()]);
            assert_eq!(error, None);
        }
        other => panic!("expected TakenOver, got {:?}", std::mem::discriminant(&other)),
    }
    match guard.take_over_held_set(&h2, false, None, vec![]) {
        TakeOverOutcome::Released { prior_holder } => assert_eq!(prior_holder, h2),
        other => panic!("expected Released, got {:?}", std::mem::discriminant(&other)),
    }
    assert!(!guard.is_holding_locked());

    // Pre-login hold blocks gateway lookup context and returns true from update_held_allow_networks.
    let h3 = guard.new_own_holder();
    guard.install_login(&h3, &login).unwrap();
    assert!(guard.gateway_lookup_context_locked().is_blocked());
    assert!(guard.update_held_allow_networks(&["10.0.0.0/8".into()]));

    // expire_login_flow removes only matching holder + matching flow.
    let flow = crate::relay::DatagramFlow {
        listener: 45011,
        source: std::net::SocketAddrV4::new(std::net::Ipv4Addr::new(192, 0, 2, 10), 54322),
        peer: std::net::SocketAddrV4::new(std::net::Ipv4Addr::new(198, 51, 100, 7), 443),
        interface: "en0".into(),
    };
    let other_flow = crate::relay::DatagramFlow { listener: 45012, ..flow.clone() };
    assert!(guard.allow_login_flow(&h3, &flow));
    assert!(guard.expire_login_flow("cisco", &flow));
    assert_eq!(guard.held_record_snapshot().and_then(|r| r.inputs.negotiated_flow), Some(flow.clone()));
    assert!(guard.expire_login_flow(&h3, &other_flow));
    assert_eq!(guard.held_record_snapshot().and_then(|r| r.inputs.negotiated_flow), Some(flow.clone()));
    assert!(guard.expire_login_flow(&h3, &flow));
    assert_eq!(guard.held_record_snapshot().and_then(|r| r.inputs.negotiated_flow), None);

    // USER release does not write last-release.json; APP_GONE release writes it.
    assert!(!guard.release(Some(&h3), reason::USER));
    assert!(guard.last_release().is_none());

    // excludes_tunnel_dns_snapshot checks tunnel_if, strict_dns/direct_table, and tunnel_dns_servers.
    let h4 = guard.new_own_holder();
    let dns_tunnel = Inputs {
        tunnel_if: "utun5".into(),
        gateway_ips: vec!["198.51.100.7".into()],
        physical_if: "en0".into(),
        tunnel_dns_servers: vec!["10.0.0.53".into()],
        strict_dns: true,
        direct_table: false,
        ..Inputs::default()
    };
    assert_eq!(guard.apply(&h4, true, &dns_tunnel), None);
    assert!(!guard.excludes_tunnel_dns_snapshot("utun5", std::net::Ipv4Addr::new(10, 0, 0, 53)));
    assert!(guard.excludes_tunnel_dns_snapshot("utun5", std::net::Ipv4Addr::new(10, 0, 0, 54)));
    assert!(!guard.excludes_tunnel_dns_snapshot("utun9", std::net::Ipv4Addr::new(10, 0, 0, 54)));
    let loose_tunnel = Inputs { strict_dns: false, direct_table: false, ..dns_tunnel };
    assert_eq!(guard.apply(&h4, true, &loose_tunnel), None);
    assert!(!guard.excludes_tunnel_dns_snapshot("utun5", std::net::Ipv4Addr::new(10, 0, 0, 54)));
    assert!(!guard.release(Some(&h4), reason::APP_GONE));
    assert_eq!(guard.last_release().map(|r| r.reason), Some(reason::APP_GONE.to_string()));
}

#[test]
fn audit_pf_reload_direct_grace_and_login_flow_guards_kill_remaining_mutants() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("pfctl.log");
    let flag_disabled = dir.path().join("pf-disabled");
    let flag_fail_unload = dir.path().join("fail-unload");
    let flag_fail_table = dir.path().join("fail-table");
    let tool = write_pfctl_stub(
        dir.path(),
        &format!(
            r#"printf '%s\n' "$*" >> '{}'
if [ "$*" = "-s info" ] && [ -f '{}' ]; then echo "Status: Disabled"; exit 0; fi
case "$*" in
    *"-F rules") if [ -f '{}' ]; then exit 1; fi ;;
    *"-T "*) if [ -f '{}' ]; then exit 1; fi ;;
esac
"#,
            log.display(),
            flag_disabled.display(),
            flag_fail_unload.display(),
            flag_fail_table.display()
        ),
    );
    let guard = Arc::new(Guard::new(Settings {
        support_dir: dir.path().to_owned(),
        boot: Some("B1".into()),
        grace: Duration::from_millis(80),
        pfctl: Some(tool.to_string_lossy().into_owned()),
    }));
    guard.owner_attached();

    // 1. was_superseded_locked & install_login / install_and_verify_login invalid input guards.
    let h1 = guard.new_own_holder();
    assert!(!guard.was_superseded_locked(&h1));
    let mut bad_no_port = Inputs::login("en0", vec!["198.51.100.7".into()], 443);
    bad_no_port.login_port = None;
    assert!(guard.install_login(&h1, &bad_no_port).is_err());
    assert!(guard.install_and_verify_login(&h1, &bad_no_port).is_err());
    let mut bad_with_tun = Inputs::login("en0", vec!["198.51.100.7".into()], 443);
    bad_with_tun.tunnel_if = "utun5".into();
    assert!(guard.install_login(&h1, &bad_with_tun).is_err());
    assert!(guard.install_and_verify_login(&h1, &bad_with_tun).is_err());

    // 2. apply_locked: direct_table staging + table failure fallback + old_state_notice clear on connect.
    let tunnel = Inputs {
        tunnel_if: "utun5".into(),
        gateway_ips: vec![" 198.51.100.7 ".into(), "bad,comma".into(), "".into()],
        physical_if: "en0".into(),
        allow_networks: vec!["192.168.0.0/16".into()],
        local_dns_servers: vec!["192.168.1.1".into()],
        direct_table: true,
        strict_dns: true,
        block_direct: false,
        ..Inputs::default()
    };
    let generated = text(true, &tunnel).expect("valid tunnel rules");
    assert!(generated.contains("198.51.100.7") && !generated.contains("bad,comma"));

    std::fs::write(&flag_fail_table, "").unwrap();
    assert!(guard.apply(&h1, false, &tunnel).is_some(), "table flush failure must keep base protection with error");
    std::fs::remove_file(&flag_fail_table).unwrap();

    *guard.old_state_notice.lock().unwrap() = Some("old notice".into());
    assert_eq!(guard.apply(&h1, true, &tunnel), None);
    assert_eq!(guard.old_state_notice(), None, "connected apply must clear old_state_notice");
    assert!(guard.add_direct(&["203.0.113.5".into()]));

    // 3. audit_pf: healthy skips reload; wrong/stale holder skips; cleared anchor reloads; disabled re-enables + reloads.
    let load_count = || std::fs::read_to_string(dir.path().join("loads")).unwrap().lines().count();
    let before_audit = load_count();
    assert_eq!(guard.audit_pf(&h1), None);
    assert_eq!(load_count(), before_audit, "healthy pf must not reload");
    assert_eq!(guard.audit_pf("cisco"), None);
    assert_eq!(load_count(), before_audit, "wrong holder must not reload");

    // Clear anchor rules externally: audit_pf must restore our anchor.
    std::fs::write(dir.path().join("rules"), "# empty\n").unwrap();
    assert_eq!(guard.audit_pf(&h1), None);
    assert!(load_count() > before_audit, "cleared anchor must trigger reload");

    // Disable pf externally: audit_pf must drop token, re-enable (-E), and reload.
    let before_disable = load_count();
    let enables_before = std::fs::read_to_string(&log).unwrap().lines().filter(|l| *l == "-E").count();
    std::fs::write(&flag_disabled, "").unwrap();
    // audit_pf calls acquire_enable -> -E, then confirm_active -> -s info; remove flag only if -E succeeds?
    // Even if confirm_active sees Disabled and returns error, audit_pf MUST have dropped token & invoked -E!
    let _ = guard.audit_pf(&h1);
    std::fs::remove_file(&flag_disabled).unwrap();
    let enables_after = std::fs::read_to_string(&log).unwrap().lines().filter(|l| *l == "-E").count();
    assert!(enables_after > enables_before, "externally disabled pf must drop stale token and run -E");
    assert!(load_count() > before_disable);
    // Restore clean confirmed state.
    assert_eq!(guard.audit_pf(&h1), None);

    // 4. allow_login_flow rejects connected/tunnel/wrong/stale/suppressed holds.
    let flow = crate::relay::DatagramFlow {
        listener: 45020,
        source: std::net::SocketAddrV4::new(std::net::Ipv4Addr::new(192, 0, 2, 10), 54325),
        peer: std::net::SocketAddrV4::new(std::net::Ipv4Addr::new(198, 51, 100, 7), 443),
        interface: "en0".into(),
    };
    assert!(!guard.allow_login_flow(&h1, &flow), "tunnel hold must reject allow_login_flow");
    assert!(!guard.allow_login_flow("cisco", &flow), "wrong holder must reject allow_login_flow");

    // 5. refresh_bootstrap_dns when superseded: identical physical+servers skips load; changing either reloads.
    guard.supersede_own_holders();
    assert!(guard.was_superseded_locked(&h1));
    let before_dns = load_count();
    assert!(guard.refresh_bootstrap_dns("en0", &["192.168.1.1".into()]));
    assert_eq!(load_count(), before_dns, "unchanged bootstrap DNS must not reload");
    assert!(guard.refresh_bootstrap_dns("en0", &["192.168.1.9".into()]));
    assert!(load_count() > before_dns, "changed DNS server must reload");
    let after_srv = load_count();
    assert!(guard.refresh_bootstrap_dns("en2", &["192.168.1.9".into()]));
    assert!(load_count() > after_srv, "changed physical_if must reload");

    // 6. adopt_at_start reloads persisted direct addresses (-T add 203.0.113.5).
    let restarted = Arc::new(Guard::new(Settings {
        support_dir: dir.path().to_owned(),
        boot: Some("B1".into()),
        grace: Duration::from_millis(80),
        pfctl: Some(tool.to_string_lossy().into_owned()),
    }));
    let adds_before = std::fs::read_to_string(&log).unwrap().matches("-T add 203.0.113.5").count();
    restarted.adopt_at_start();
    let adds_after = std::fs::read_to_string(&log).unwrap().matches("-T add 203.0.113.5").count();
    assert!(adds_after > adds_before, "adopt_at_start must reload saved direct addresses");
    restarted.owner_attached();

    // 7. Grace hook: cancelled first grace does not fire; second unattached grace fires; unload failure while unattached re-arms grace.
    let fired = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let fired_c = fired.clone();
    restarted.set_on_grace_expired(Arc::new(move || {
        fired_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }));
    assert!(restarted.owner_lost(true));
    restarted.owner_attached();
    restarted.owner_attached(); // bumps grace_generation twice (kills += 1 -> *= 1)
    std::thread::sleep(Duration::from_millis(120));
    assert_eq!(fired.load(std::sync::atomic::Ordering::SeqCst), 0, "re-attached owner must cancel grace");

    assert!(restarted.owner_lost(true));
    let deadline = Instant::now() + Duration::from_secs(2);
    while fired.load(std::sync::atomic::Ordering::SeqCst) == 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(fired.load(std::sync::atomic::Ordering::SeqCst), 1, "expired grace must fire on_grace_expired");

    // Failed unload when owner_present == false must re-arm grace for retry.
    std::fs::write(&flag_fail_unload, "").unwrap();
    assert!(restarted.release(None, reason::APP_GONE));
    assert!(restarted.state.lock().unwrap().grace.is_some(), "failed unload while unattached must re-arm grace");
    std::fs::remove_file(&flag_fail_unload).unwrap();
    restarted.owner_attached();
    assert!(!restarted.release(None, reason::USER));

    // 8. Pfctl::audit_input size limit: 512 KiB passes, 512 KiB + 1 byte is rejected.
    let size_tool = dir.path().join("pfctl-size");
    std::fs::write(
        &size_tool,
        "#!/bin/sh\nhead -c \"$1\" /dev/zero | tr '\\0' 'a'\n",
    )
    .unwrap();
    std::fs::set_permissions(&size_tool, std::fs::Permissions::from_mode(0o700)).unwrap();
    let pf_sz = Pfctl {
        path: Some(size_tool.to_string_lossy().into_owned()),
        token: None,
        bounded_load_attempts: 0,
        audit_child_timed_out: std::cell::Cell::new(false),
    };
    assert!(pf_sz.audit(&["524288"], Instant::now() + Duration::from_secs(5)).is_ok());
    assert!(pf_sz.audit(&["524289"], Instant::now() + Duration::from_secs(5)).is_err());
}

#[test]
fn round2_network_guard_remaining_mutants_killed() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("pfctl.log");
    let rules_file = dir.path().join("rules");
    let flag_disabled = dir.path().join("disabled");
    let flag_empty_sr = dir.path().join("empty-sr");
    let flag_fail_states = dir.path().join("fail-states");
    let tool = dir.path().join("pfctl");
    std::fs::write(
        &tool,
        r#"#!/bin/sh
D=${0%/*}
printf '%s\n' "$*" >> "$D/pfctl.log"
case "$*" in
  '-E')
    echo 'Token : 7701' >&2
    exit 0 ;;
  '-X '*) exit 0 ;;
  '-s info')
    if [ -f "$D/disabled" ]; then echo 'Status: Disabled'; else echo 'Status: Enabled'; fi
    exit 0 ;;
  '-s rules')
    echo 'anchor "com.apple/300.AlwaysConnect" all'
    exit 0 ;;
  '-a com.apple/300.AlwaysConnect -o none -f -')
    cat > "$D/rules"
    echo load >> "$D/loads"
    exit 0 ;;
  '-a com.apple/300.AlwaysConnect -s rules')
    if [ -f "$D/empty-sr" ]; then exit 0; fi
    cat "$D/rules" 2>/dev/null || true
    exit 0 ;;
  '-a com.apple/300.AlwaysConnect -s Anchors')
    exit 0 ;;
  '-a com.apple/300.AlwaysConnect -F rules')
    : > "$D/rules"
    exit 0 ;;
  '-a com.apple/300.AlwaysConnect -t direct_ips -T '*)
    exit 0 ;;
  '-vv -s states')
    if [ -f "$D/fail-states" ]; then exit 1; fi
    exit 0 ;;
  *)
    exit 0 ;;
esac
"#,
    )
    .unwrap();
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o700)).unwrap();

    // 1. text() 187:60: login_port + non-empty tunnel_if must generate tunnel rules (not login-only),
    // and connected=true + login_port + empty tunnel_if must NOT take the login-only branch.
    let split_tunnel = Inputs {
        physical_if: "en0".into(),
        tunnel_if: "utun4".into(),
        gateway_ips: vec!["198.51.100.7".into()],
        login_port: Some(443),
        strict_dns: true,
        ..Inputs::default()
    };
    let rendered = text(false, &split_tunnel).expect("split tunnel blocking rules");
    assert!(rendered.contains("utun4"), "non-empty tunnel_if must not take login-only branch: {rendered}");
    let conn_empty_tun = Inputs {
        physical_if: "en0".into(),
        tunnel_if: String::new(),
        gateway_ips: vec!["198.51.100.7".into()],
        login_port: Some(443),
        ..Inputs::default()
    };
    assert!(
        text(true, &conn_empty_tun).is_none(),
        "connected=true with empty tunnel_if must not fall into login-only rules"
    );

    // 2. ConfirmError::log_reason & Guard::release_detail exact mappings.
    assert_eq!(pfctl::ConfirmError::Disabled.log_reason(), "pf is not enabled after load");
    assert_eq!(pfctl::ConfirmError::StatusUnknown.log_reason(), "pf status could not be verified after load");
    assert_eq!(pfctl::ConfirmError::AnchorMissing.log_reason(), "pf anchor rules not active after load");
    assert_eq!(Guard::release_detail(reason::USER), crate::event_history::Detail::User);
    assert_eq!(Guard::release_detail(reason::APP_GONE), crate::event_history::Detail::AppGone);
    assert_eq!(Guard::release_detail(reason::REBOOT), crate::event_history::Detail::Reboot);
    assert_eq!(Guard::release_detail(reason::UPGRADE), crate::event_history::Detail::Upgrade);
    assert_eq!(Guard::release_detail("custom"), crate::event_history::Detail::Other);

    // 3. login_networks::own_networks_from & own_lan_addresses_from (kills all 11 login_networks.rs mutants).
    let attached = vec![
        ("en0".to_owned(), (0xC0A8_0100u32, 0xC0A8_01FFu32)), // 192.168.1.0/24 private on en0 -> kept
        ("en1".to_owned(), (0x0A00_0000u32, 0x0A00_00FFu32)), // different card -> skipped
        ("en0".to_owned(), (0xC633_6400u32, 0xC633_64FFu32)), // public 198.51.100.0/24 -> skipped
        ("en0".to_owned(), (0x0A00_0000u32, 0x0BFF_FFFFu32)), // /7 private start -> public end -> skipped
        ("en0".to_owned(), (0x0A00_0000u32, 0x0AFF_FFFFu32)), // 10.0.0.0/8 boundary (prefix == 8) -> kept
        ("en0".to_owned(), (0x0000_0000u32, 0x7FFF_FFFFu32)), // /1 -> skipped
    ];
    let nets: Vec<String> = login_networks::own_networks_from("en0", &attached).collect();
    assert_eq!(nets, vec!["192.168.1.0/24", "10.0.0.0/8"]);
    let ranges: Vec<(u32, u32)> = vec![(0xC0A8_0100, 0xC0A8_01FF)];
    let lan_ips = login_networks::own_lan_addresses_from(
        &ranges,
        [0xC0A8_0105u32, 0x0A00_0001u32, 0xC0A8_01FEu32].into_iter(),
    );
    assert_eq!(lan_ips, vec![0xC0A8_0105u32, 0xC0A8_01FEu32]);

    // 4. ensure_dir creates nested support_dir with mode 0o700.
    let nested_dir = dir.path().join("nested").join("guard-support");
    assert!(!nested_dir.exists());
    let guard = Arc::new(Guard::new(Settings {
        support_dir: nested_dir.clone(),
        boot: Some("B1".into()),
        grace: Duration::from_millis(60),
        pfctl: Some(tool.to_string_lossy().into_owned()),
    }));
    guard.owner_attached();

    // 5. install_and_verify_login rejects single-condition invalid inputs with exact error.
    let h1 = guard.new_own_holder();
    assert_eq!(
        guard.install_and_verify_login(&h1, &Inputs::default()).unwrap_err(),
        "登录保护规则无效"
    );
    assert_eq!(
        guard.install_and_verify_login(&h1, &split_tunnel).unwrap_err(),
        "登录保护规则无效"
    );

    // 6. note_allow_networks + is_lan_closed_locked (explicit own_lans so macOS host IPs don't skew).
    assert_eq!(guard.note_allow_networks_with_own(&[], &[]), None);
    assert!(!guard.is_lan_closed_locked());
    assert_eq!(guard.note_allow_networks_with_own(&[], &[0xC0A8_0105]), None);
    assert!(guard.is_lan_closed_locked());
    assert_eq!(guard.note_allow_networks_with_own(&["192.168.1.0/24".into()], &[0xC0A8_0105]), None);
    assert!(!guard.is_lan_closed_locked());

    // 7. login_networks_changed: adding a rule does NOT call -ss; removing a rule DOES call -ss.
    let login = Inputs::login("en0", vec!["198.51.100.7".into()], 443);
    assert_eq!(guard.install_login(&h1, &login), Ok(()));
    assert!(nested_dir.exists());
    assert_eq!(std::fs::metadata(&nested_dir).unwrap().permissions().mode() & 0o777, 0o700);
    std::fs::write(&flag_fail_states, "").unwrap();
    // Adding a directnet must NOT clear existing states (so failing -ss must not trigger an error).
    assert_eq!(guard.update_login_networks("directnet:10.5.0.0/16"), None);
    // Removing a directnet MUST clear states (failing -ss surfaces the exact notice).
    assert_eq!(
        guard.update_login_networks("").as_deref(),
        Some("放行规则已更新，旧连接清理未确认")
    );
    std::fs::remove_file(&flag_fail_states).unwrap();

    // 8. allow_login_flow: every single guard condition tested in isolation!
    let flow = crate::relay::DatagramFlow {
        listener: 45020,
        source: std::net::SocketAddrV4::new(std::net::Ipv4Addr::new(192, 0, 2, 10), 54325),
        peer: std::net::SocketAddrV4::new(std::net::Ipv4Addr::new(198, 51, 100, 7), 443),
        interface: "en0".into(),
    };
    // 8a. Only owner_present == false.
    { guard.state.lock().unwrap().owner_present = false; }
    assert!(!guard.allow_login_flow(&h1, &flow));
    { guard.state.lock().unwrap().owner_present = true; }
    // 8b. Only record.holder != holder (non-stale holder).
    assert!(!guard.allow_login_flow("cisco", &flow));
    // 8c. Only is_suppressed == true.
    { guard.state.lock().unwrap().suppressed_own_generation = 1; }
    assert!(!guard.allow_login_flow(&h1, &flow));
    { guard.state.lock().unwrap().suppressed_own_generation = 0; }
    // 8d. Only connected == true.
    { guard.state.lock().unwrap().record.as_mut().unwrap().connected = true; }
    assert!(!guard.allow_login_flow(&h1, &flow));
    { guard.state.lock().unwrap().record.as_mut().unwrap().connected = false; }
    // 8e. Only tunnel_if non-empty.
    { guard.state.lock().unwrap().record.as_mut().unwrap().inputs.tunnel_if = "utun4".into(); }
    assert!(!guard.allow_login_flow(&h1, &flow));
    { guard.state.lock().unwrap().record.as_mut().unwrap().inputs.tunnel_if.clear(); }
    // 8f. Only login_port == None.
    { guard.state.lock().unwrap().record.as_mut().unwrap().inputs.login_port = None; }
    assert!(!guard.allow_login_flow(&h1, &flow));
    { guard.state.lock().unwrap().record.as_mut().unwrap().inputs.login_port = Some(443); }
    // 8g. Only is_stale == true (holder matches record, but own_generation moved on).
    { guard.state.lock().unwrap().own_generation += 1; }
    assert!(!guard.allow_login_flow(&h1, &flow));
    { guard.state.lock().unwrap().own_generation -= 1; }

    // 9. gateway_lookup_context_locked: blocked ONLY when login_port.is_some() && tunnel_if.is_empty().
    assert!(guard.gateway_lookup_context_locked().is_blocked());
    { guard.state.lock().unwrap().record.as_mut().unwrap().inputs.tunnel_if = "utun4".into(); }
    assert!(!guard.gateway_lookup_context_locked().is_blocked());
    {
        let mut s = guard.state.lock().unwrap();
        let rec = s.record.as_mut().unwrap();
        rec.inputs.tunnel_if.clear();
        rec.inputs.login_port = None;
    }
    assert!(!guard.gateway_lookup_context_locked().is_blocked());

    // 10. refresh_bootstrap_dns:
    // (a) login_port=Some(443) + tunnel_if="utun4" returns true (kills 959:48 && -> ||);
    // (b) login_port=None + tunnel_if="utun4" + strict_dns=false + direct_table=true reloads (kills 960:48 || -> &&).
    let loads = || std::fs::read_to_string(dir.path().join("loads")).unwrap_or_default().lines().count();
    let h2 = guard.new_own_holder();
    assert_eq!(guard.apply(&h2, false, &split_tunnel), None);
    let before_split_dns = loads();
    assert!(guard.refresh_bootstrap_dns("en0", &["192.168.1.9".into()]));
    assert_eq!(loads(), before_split_dns);

    let direct_only = Inputs {
        physical_if: "en0".into(),
        tunnel_if: "utun4".into(),
        gateway_ips: vec!["198.51.100.7".into()],
        local_dns_servers: vec!["192.168.1.1".into()],
        strict_dns: false,
        direct_table: true,
        block_direct: true,
        ..Inputs::default()
    };
    assert_eq!(guard.apply(&h2, false, &direct_only), None);
    let before_refresh = loads();
    assert!(guard.refresh_bootstrap_dns("en0", &["192.168.1.9".into()]));
    assert!(loads() > before_refresh, "blocking hold with direct_table=true & strict_dns=false must reload DNS");

    // 11. apply_locked staging checks (658:35, 660:65, 660:86).
    let staged_base = direct_only.clone();
    let table_ops = || std::fs::read_to_string(&log).unwrap_or_default().matches("-t direct_ips -T").count();
    let before_bd_loads = loads();
    let before_bd_table = table_ops();
    assert_eq!(guard.apply(&h2, false, &staged_base), None);
    assert_eq!(loads() - before_bd_loads, 1, "block_direct=true must load once without staging");
    assert_eq!(table_ops(), before_bd_table, "block_direct=true must not flush direct table");

    // Already holding base (connected=false, block_direct=true): applying connected=false, block_direct=false skips staging (1 load).
    let mut unblocked = staged_base.clone();
    unblocked.block_direct = false;
    let l1 = loads();
    assert_eq!(guard.apply(&h2, false, &unblocked), None);
    assert_eq!(loads() - l1, 1, "already staged base must load once");

    // Reset to base (connected=false, block_direct=true), then apply connected=true, block_direct=false: connected differs -> must stage (2 loads).
    assert_eq!(guard.apply(&h2, false, &staged_base), None);
    let l2 = loads();
    assert_eq!(guard.apply(&h2, true, &unblocked), None);
    assert_eq!(loads() - l2, 2, "different connected flag must stage base before table replace");

    // 12. audit_pf: (a) Enabled + cleared anchor reloads WITHOUT re-running -E; (b) empty expected rules + empty -sr does not reload.
    let enables = || std::fs::read_to_string(&log).unwrap_or_default().lines().filter(|l| *l == "-E").count();
    let e_before = enables();
    std::fs::write(&rules_file, "").unwrap();
    assert_eq!(guard.audit_pf(&h2), None);
    assert_eq!(enables(), e_before, "Enabled pf with cleared anchor must keep existing token without -E");

    // When expected_active == false (text() returns None) and anchor is empty, audit_pf treats loaded=true (kills 614:43 || -> &&).
    let l_empty = loads();
    { guard.state.lock().unwrap().record.as_mut().unwrap().inputs.gateway_ips.clear(); }
    std::fs::write(&flag_empty_sr, "").unwrap();
    assert_eq!(guard.audit_pf(&h2), None);
    std::fs::remove_file(&flag_empty_sr).unwrap();
    assert_eq!(loads(), l_empty, "no active rules + empty anchor must not trigger spurious reload");
    { guard.state.lock().unwrap().record.as_mut().unwrap().inputs.gateway_ips = vec!["198.51.100.7".into()]; }

    // 13. release_locked 1159:31 & 1159:34:
    // (a) held in memory with guard.json missing on disk still releases and writes release.json;
    std::fs::remove_file(guard.record_path()).unwrap();
    assert!(!guard.release(None, reason::APP_GONE));
    assert!(!guard.is_holding_snapshot());
    assert!(guard.last_release().is_some());
    // (b) empty guard with no guard.json on disk must NOT write release.json;
    let _ = std::fs::remove_file(guard.release_path());
    assert!(!guard.release(None, reason::APP_GONE));
    assert!(guard.last_release().is_none());

    // 14. release(Some(h)) 773:35 & 773:95:
    // (a) no record, no deadline, leftover pf-release-token -> release(Some(h)) must remove token.
    std::fs::write(guard.release_token_path(), "7701\n").unwrap();
    assert!(!guard.release(Some(&h2), reason::USER));
    assert!(!guard.release_token_path().exists(), "release(Some(h)) with no record must still clear deferred token");
    // (b) read_release_token rejects empty and non-digit tokens, accepts digits.
    std::fs::write(guard.release_token_path(), "   \n").unwrap();
    assert_eq!(guard.read_release_token(), None);
    std::fs::write(guard.release_token_path(), "abc123\n").unwrap();
    assert_eq!(guard.read_release_token(), None);
    std::fs::write(guard.release_token_path(), " 98765 \n").unwrap();
    assert_eq!(guard.read_release_token().as_deref(), Some("98765"));
    let _ = std::fs::remove_file(guard.release_token_path());

    // (c) armed login_deadline owned by h3 -> release(Some(&h3)) clears pending deadline!
    let h3 = guard.new_own_holder();
    let deadline_tok = guard.arm_login_deadline(
        &h3,
        "en0",
        443,
        login_deadline::uptime_ns().unwrap() + Duration::from_secs(2).as_nanos() as u64,
    );
    assert_ne!(deadline_tok, 0);
    assert!(guard.has_pending_login_deadline_snapshot());
    assert!(!guard.release(Some(&h3), reason::USER));
    assert!(!guard.has_pending_login_deadline_snapshot(), "holder releasing its own armed deadline must clear it");

    // 15. load_and_persist 742:12 & start_grace 1232:54: unattached guard starts grace and waits full grace before firing.
    let unattached_dir = dir.path().join("unattached");
    let unattached = Arc::new(Guard::new(Settings {
        support_dir: unattached_dir.clone(),
        boot: Some("B1".into()),
        grace: Duration::from_millis(80),
        pfctl: Some(tool.to_string_lossy().into_owned()),
    }));
    let grace_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let gh_c = grace_hits.clone();
    unattached.set_on_grace_expired(Arc::new(move || {
        gh_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }));
    let hu = unattached.new_own_holder();
    let grace_started = Instant::now();
    assert_eq!(unattached.apply(&hu, false, &direct_only), None);
    let wait_until = Instant::now() + Duration::from_secs(2);
    while grace_hits.load(std::sync::atomic::Ordering::SeqCst) == 0 && Instant::now() < wait_until {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(grace_hits.load(std::sync::atomic::Ordering::SeqCst), 1, "unattached apply must start grace");
    assert!(
        grace_started.elapsed() >= Duration::from_millis(40),
        "start_grace must wait grace duration (not Instant::now() - grace), elapsed={:?}",
        grace_started.elapsed()
    );
    unattached.owner_attached();
    assert!(!unattached.release(None, reason::USER));

    // 16. adopt_at_start 1126:65 (login) & 1136:66 (normal): load succeeds but confirm_active fails (-sr empty) => confirmed=false.
    std::fs::write(&flag_empty_sr, "").unwrap();
    for is_login in [true, false] {
        let adopt_dir = dir.path().join(if is_login { "adopt-login" } else { "adopt-normal" });
        std::fs::create_dir_all(&adopt_dir).unwrap();
        let rec = Record {
            boot_session: "B1".into(),
            token: Some("7701".into()),
            holder: "own:1".into(),
            connected: false,
            inputs: if is_login {
                Inputs::login("en0", vec!["198.51.100.7".into()], 443)
            } else {
                direct_only.clone()
            },
            direct: None,
        };
        std::fs::write(adopt_dir.join("guard.json"), serde_json::to_vec(&rec).unwrap()).unwrap();
        let adopted = Arc::new(Guard::new(Settings {
            support_dir: adopt_dir,
            boot: Some("B1".into()),
            grace: Duration::from_secs(30),
            pfctl: Some(tool.to_string_lossy().into_owned()),
        }));
        adopted.adopt_at_start();
        assert!(!adopted.is_confirmed_snapshot(), "unconfirmed adopt (is_login={is_login}) must set confirmed=false");
        adopted.owner_attached();
        assert!(!adopted.release(None, reason::USER));
    }
    std::fs::remove_file(&flag_empty_sr).unwrap();

    // 17. Pfctl::load_before 272:33 & 272:68: existing token + Enabled skips -E; existing token + Disabled re-runs -E.
    let mut pf = Pfctl {
        path: Some(tool.to_string_lossy().into_owned()),
        token: Some("9999".into()),
        bounded_load_attempts: 0,
        audit_child_timed_out: std::cell::Cell::new(false),
    };
    let anchor = text(false, &login).unwrap();
    let e1 = enables();
    pf.load_before(&anchor, &login, Instant::now() + Duration::from_secs(5)).unwrap();
    assert_eq!(pf.token.as_deref(), Some("9999"), "Enabled pf must retain existing token");
    assert_eq!(enables(), e1, "Enabled pf with token must not invoke -E");
    std::fs::write(&flag_disabled, "").unwrap();
    pf.load_before(&anchor, &login, Instant::now() + Duration::from_secs(5)).unwrap();
    std::fs::remove_file(&flag_disabled).unwrap();
    assert_eq!(pf.token.as_deref(), Some("7701"), "Disabled pf must drop stale token and re-enable");
    assert!(enables() > e1);
}

#[test]
fn initial_load_failure_clears_persist_notice_and_flushes_partial_anchor() {
    // Review #7a: when disk is full (persist_record sets PERSIST_NOTICE) AND
    // the initial `pfctl -f -` fails/times out after writing partial rules,
    // load_and_persist must clear persist_notice AND unload the partial anchor
    // so the panel never claims PF is active and no ghost rules remain.
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("pfctl-init-fail.log");
    let rules = dir.path().join("rules");
    let tool = write_pfctl_stub(
        dir.path(),
        &format!(
            "printf '%s\\n' \"$*\" >> '{}'\n\
             case \"$*\" in\n\
               *\" -f -\"*)\n\
                 echo 'block drop out quick all' > '{}'\n\
                 exit 1 ;;\n\
             esac\n",
            log.display(),
            rules.display()
        ),
    );
    // Block guard.json.tmp with a directory so persist_record fails (EISDIR).
    std::fs::create_dir(dir.path().join("guard.json.tmp")).unwrap();
    let guard = Arc::new(Guard::new(Settings {
        support_dir: dir.path().to_owned(),
        boot: Some("B1".into()),
        grace: Duration::from_secs(120),
        pfctl: Some(tool.to_string_lossy().into_owned()),
    }));
    guard.owner_attached();
    let holder = guard.new_own_holder();
    let inputs = Inputs {
        tunnel_if: "utun5".into(),
        gateway_ips: vec!["198.51.100.7".into()],
        physical_if: "en0".into(),
        allow_networks: vec!["192.168.0.0/16".into()],
        ..Inputs::default()
    };
    assert!(guard.apply(&holder, false, &inputs).is_some(), "initial load must fail");
    assert_eq!(
        guard.old_state_notice(),
        None,
        "failed initial load must clear misleading PERSIST_NOTICE"
    );
    let logged = std::fs::read_to_string(&log).unwrap();
    assert!(
        logged.contains("-F rules"),
        "failed initial load must flush any partial anchor rules: {logged}"
    );
    assert!(
        std::fs::read_to_string(&rules).unwrap().trim().is_empty(),
        "partial anchor rules must be flushed after initial load failure"
    );
}

#[test]
fn release_unload_and_repersist_both_fail_keeps_release_token() {
    // Review #7b: if pfctl -F rules fails during release AND re-persisting
    // guard.json also fails (e.g. disk full), pf-release-token must be kept so
    // a subsequent crash can still return the kernel PF enable token.
    let dir = tempfile::tempdir().unwrap();
    let fail_flush = dir.path().join("fail-flush");
    let tool = write_pfctl_stub(
        dir.path(),
        &format!(
            "case \"$*\" in\n\
               *\"-F rules\"*) [ -f '{}' ] && exit 1 ;;\n\
             esac\n",
            fail_flush.display()
        ),
    );
    let guard = Arc::new(Guard::new(Settings {
        support_dir: dir.path().to_owned(),
        boot: Some("B1".into()),
        grace: Duration::from_secs(120),
        pfctl: Some(tool.to_string_lossy().into_owned()),
    }));
    guard.owner_attached();
    let holder = guard.new_own_holder();
    let inputs = Inputs {
        tunnel_if: "utun5".into(),
        gateway_ips: vec!["198.51.100.7".into()],
        physical_if: "en0".into(),
        allow_networks: vec!["192.168.0.0/16".into()],
        ..Inputs::default()
    };
    assert_eq!(guard.apply(&holder, false, &inputs), None);
    // Inject both unload failure and guard.json re-persist failure (EISDIR).
    std::fs::write(&fail_flush, "").unwrap();
    std::fs::create_dir(dir.path().join("guard.json.tmp")).unwrap();
    assert!(guard.release(None, reason::USER), "failed unload keeps hold active");
    assert!(
        dir.path().join("pf-release-token").is_file(),
        "pf-release-token must be kept when both unload and guard.json re-persist fail"
    );
    let raw_tok = std::fs::read_to_string(dir.path().join("pf-release-token")).unwrap();
    let mut tok_lines = raw_tok.lines();
    assert_eq!(tok_lines.next(), Some("42"));
    assert_eq!(tok_lines.next(), Some("boot=B1"));
}

#[test]
fn adopt_at_start_different_boot_clears_stale_release_token() {
    // Review #7c: after a reboot, an earlier boot's guard.json AND any stale
    // pf-release-token must both be removed so status/reset-network never read
    // an expired token from the previous boot.
    let dir = tempfile::tempdir().unwrap();
    let tool = write_pfctl_stub(dir.path(), "");
    let saved = Record {
        boot_session: "OLD_BOOT".into(),
        token: Some("42".into()),
        holder: "own:1".into(),
        connected: false,
        inputs: Inputs {
            tunnel_if: "utun5".into(),
            gateway_ips: vec!["198.51.100.7".into()],
            physical_if: "en0".into(),
            ..Inputs::default()
        },
        direct: None,
    };
    std::fs::write(dir.path().join("guard.json"), serde_json::to_vec(&saved).unwrap()).unwrap();
    std::fs::write(dir.path().join("pf-release-token"), "42").unwrap();
    let guard = Arc::new(Guard::new(Settings {
        support_dir: dir.path().to_owned(),
        boot: Some("NEW_BOOT".into()),
        grace: Duration::from_secs(120),
        pfctl: Some(tool.to_string_lossy().into_owned()),
    }));
    guard.adopt_at_start();
    assert!(!dir.path().join("guard.json").exists());
    assert!(
        !dir.path().join("pf-release-token").exists(),
        "reboot cleanup must also remove stale pf-release-token from the earlier boot"
    );
}

#[test]
fn adopt_at_start_stale_boot_release_token_without_guard_json_is_dropped_and_reacquires_pf() {
    // Round-2 review R2-1A: if the Mac rebooted right after guard.json was
    // removed mid-release (leaving only pf-release-token), the old boot's
    // token is invalid in the new kernel. adopt_at_start must drop it without
    // poisoning s.pf.token so the first apply on the new boot still calls
    // `pfctl -E` even when PF is already enabled externally.
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("pfctl.log");
    let fail_x = dir.path().join("fail-x");
    let fail_flush = dir.path().join("fail-flush");
    let tool = write_pfctl_stub(
        dir.path(),
        &format!(
            "printf '%s\\n' \"$*\" >> '{}'\n\
             case \"$*\" in\n\
               *\"-F rules\"*) [ -f '{}' ] && exit 1 ;;\n\
               *\"-X 42\"*) [ -f '{}' ] && exit 1 ;;\n\
               *\"-s info\"*) echo 'Status: Enabled'; exit 0 ;;\n\
             esac\n",
            log.display(),
            fail_flush.display(),
            fail_x.display()
        ),
    );
    // Boot 1 ("OLD_BOOT"): load PF, then fail mid-release after guard.json removal
    // so only pf-release-token remains on disk across power loss.
    let guard_old = Arc::new(Guard::new(Settings {
        support_dir: dir.path().to_owned(),
        boot: Some("OLD_BOOT".into()),
        grace: Duration::from_secs(120),
        pfctl: Some(tool.to_string_lossy().into_owned()),
    }));
    guard_old.owner_attached();
    let h1 = guard_old.new_own_holder();
    let inputs = Inputs {
        tunnel_if: "utun5".into(),
        gateway_ips: vec!["198.51.100.7".into()],
        physical_if: "en0".into(),
        allow_networks: vec!["192.168.0.0/16".into()],
        ..Inputs::default()
    };
    assert_eq!(guard_old.apply(&h1, false, &inputs), None);
    std::fs::write(&fail_flush, "").unwrap();
    std::fs::create_dir(dir.path().join("guard.json.tmp")).unwrap();
    assert!(guard_old.release(None, reason::USER));
    assert!(!dir.path().join("guard.json").exists());
    assert!(dir.path().join("pf-release-token").is_file());
    let _ = std::fs::remove_file(&fail_flush);
    let _ = std::fs::remove_dir(dir.path().join("guard.json.tmp"));
    let _ = std::fs::write(&log, "");
    // Boot 2 ("NEW_BOOT"): old boot's token 42 is invalid (`pfctl -X 42` fails)
    // and another service already has PF enabled.
    std::fs::write(&fail_x, "").unwrap();
    let guard = Arc::new(Guard::new(Settings {
        support_dir: dir.path().to_owned(),
        boot: Some("NEW_BOOT".into()),
        grace: Duration::from_secs(120),
        pfctl: Some(tool.to_string_lossy().into_owned()),
    }));
    guard.adopt_at_start();
    assert!(
        !dir.path().join("pf-release-token").exists(),
        "stale-boot pf-release-token must be removed even when guard.json is absent"
    );
    let after_adopt = std::fs::read_to_string(&log).unwrap_or_default();
    assert!(
        !after_adopt.contains("-X 42"),
        "stale-boot token must not be passed to pfctl -X: {after_adopt}"
    );
    guard.owner_attached();
    let holder = guard.new_own_holder();
    assert_eq!(guard.apply(&holder, false, &inputs), None);
    let logged = std::fs::read_to_string(&log).unwrap();
    assert!(
        logged.contains("-E"),
        "first load on new boot must still acquire a kernel PF token via pfctl -E: {logged}"
    );
}

#[test]
fn adopt_at_start_preserves_closed_lan_for_login_hold() {
    // Low item 3 (DESIGN §154.4): Restarting the helper during login protection
    // (or downgrading a split hold with login_port) must preserve `lan_closed`
    // and never re-open LAN direct rules via `Inputs::login(...)`.
    let dir = tempfile::tempdir().unwrap();
    let tool = write_pfctl_stub(dir.path(), "");
    // Pick an attached private-LAN interface if this host has one so the test
    // exercises real `own_networks(physical)` re-injection as well as `lan_closed`.
    let attached = crate::direct_routes::attached_interfaces();
    let real_lan_if = attached
        .iter()
        .find_map(|(iface, (lo, hi))| {
            let (first, last) = (std::net::Ipv4Addr::from(*lo), std::net::Ipv4Addr::from(*hi));
            let prefix = (*lo ^ *hi).leading_zeros();
            (first.is_private() && last.is_private() && prefix >= 8).then(|| iface.clone())
        })
        .unwrap_or_else(|| "en0".into());

    let guard1 = Arc::new(Guard::new(Settings {
        support_dir: dir.path().to_owned(),
        boot: Some("SAME_BOOT".into()),
        grace: Duration::from_secs(120),
        pfctl: Some(tool.to_string_lossy().into_owned()),
    }));
    guard1.close_lan(true);
    let holder1 = guard1.new_own_holder();
    let login_inputs = Inputs::login(&real_lan_if, vec!["198.51.100.7".into()], 443);
    guard1.install_login(&holder1, &login_inputs).unwrap();
    assert!(guard1.held_locked().unwrap().1.allow_networks.is_empty());

    // Simulate helper restart on the same boot.
    let guard2 = Arc::new(Guard::new(Settings {
        support_dir: dir.path().to_owned(),
        boot: Some("SAME_BOOT".into()),
        grace: Duration::from_secs(120),
        pfctl: Some(tool.to_string_lossy().into_owned()),
    }));
    guard2.adopt_at_start();
    assert!(
        guard2.is_lan_closed_locked(),
        "adopt_at_start must restore lan_closed = true so subsequent login holds also keep LAN closed"
    );
    let adopted = guard2.held_locked().unwrap().1;
    assert!(
        adopted.allow_networks.is_empty(),
        "adopt_at_start must not re-add default LAN networks when LAN direct was off: {:?}",
        adopted.allow_networks
    );
    // A subsequent login hold before the App re-pushes settings must keep LAN closed too.
    let holder2 = guard2.new_own_holder();
    guard2.install_login(&holder2, &login_inputs).unwrap();
    assert!(
        guard2.held_locked().unwrap().1.allow_networks.is_empty(),
        "follow-up install_login after adopt_at_start must keep LAN closed"
    );
    guard2.release(None, reason::USER);
}

/// R4-3 (review4-a): When an initial PF load fails AND rollback unload/-X also
/// fails, `load_and_persist` MUST write `pf-release-token` via `write_release_token`
/// (with `boot=<uuid>` on line 2) so a reboot drops the expired token instead of
/// poisoning `s.pf.token` in `adopt_at_start`.
#[test]
fn r4_3_initial_load_and_unload_failure_writes_boot_tagged_release_token() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("calls.log");
    let tool = dir.path().join("pfctl");
    std::fs::write(
        &tool,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\ncase \"$*\" in\n  '-E') echo 'Token : 99999' >&2; exit 0 ;;\n  '-a com.apple/300.AlwaysConnect -o none -f -') exit 1 ;;\n  '-a com.apple/300.AlwaysConnect -F rules') exit 1 ;;\n  '-X 99999') exit 1 ;;\n  *) exit 0 ;;\nesac\n",
            log.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();

    let guard1 = Arc::new(Guard::new(Settings {
        support_dir: dir.path().to_owned(),
        boot: Some("BOOT_OLD".into()),
        grace: Duration::from_secs(120),
        pfctl: Some(tool.to_string_lossy().into_owned()),
    }));
    let holder = guard1.new_own_holder();
    let inputs = Inputs {
        tunnel_if: "utun5".into(),
        gateway_ips: vec!["198.51.100.7".into()],
        physical_if: "en0".into(),
        allow_networks: vec!["192.168.0.0/16".into()],
        ..Inputs::default()
    };
    let err = guard1.apply(&holder, false, &inputs);
    assert!(err.is_some(), "initial load must report failure");

    let token_raw = std::fs::read_to_string(dir.path().join("pf-release-token"))
        .expect("pf-release-token written when -X failed");
    assert!(
        token_raw.contains("boot=BOOT_OLD"),
        "R4-3: load_and_persist must record boot=<uuid> in pf-release-token, got: {token_raw:?}"
    );

    // After reboot, adopt_at_start MUST drop the stale token instead of passing it to -X.
    let log2 = dir.path().join("calls2.log");
    let tool2 = dir.path().join("pfctl2");
    std::fs::write(
        &tool2,
        format!("#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nexit 0\n", log2.display()),
    )
    .unwrap();
    std::fs::set_permissions(&tool2, std::fs::Permissions::from_mode(0o755)).unwrap();
    let guard2 = Arc::new(Guard::new(Settings {
        support_dir: dir.path().to_owned(),
        boot: Some("BOOT_NEW".into()),
        grace: Duration::from_secs(120),
        pfctl: Some(tool2.to_string_lossy().into_owned()),
    }));
    guard2.adopt_at_start();
    let calls2 = std::fs::read_to_string(&log2).unwrap_or_default();
    assert!(
        !calls2.contains("-X 99999"),
        "R4-3: reboot must not pass previous boot's token to pfctl -X: {calls2}"
    );
    assert!(!dir.path().join("pf-release-token").exists());
}

/// ENV-06: Turning on drop protection while already connected (or shrinking
/// allowed networks while blocking) calls `Guard::apply()` /
/// `update_held_allow_networks()`, not `install_and_verify_login()`. Any
/// pre-existing PF state on the physical interface would otherwise bypass
/// `block drop out quick all` in XNU `pf_test_state_tcp()` (allowing both
/// teardown packets and live user data to leak).
#[test]
fn apply_entering_blocking_clears_preexisting_physical_states_and_keeps_allowed_ones() {
    let dir = tempfile::tempdir().unwrap();
    let states_file = dir.path().join("states.txt");
    let calls_file = dir.path().join("calls.log");
    let initial_states = concat!(
        "en0 tcp 192.168.127.2:51000 -> 203.0.113.55:443       ESTABLISHED:ESTABLISHED\n",
        "   age 00:00:12, expires in 23:59:48, 10:10 pkts, 1200:2400 bytes\n",
        "   id: 0000000000000101 creatorid: 00000001\n",
        "en1 tcp 192.168.127.3:51001 -> 192.168.127.254:59200       ESTABLISHED:ESTABLISHED\n",
        "   age 00:00:10, expires in 23:59:50, 20:20 pkts, 2000:3000 bytes\n",
        "   id: 0000000000000102 creatorid: 00000001\n",
        "en1 tcp 192.168.127.4:51002 -> 192.168.127.1:80       ESTABLISHED:ESTABLISHED\n",
        "   age 00:00:08, expires in 23:59:52, 4:4 pkts, 400:400 bytes\n",
        "   id: 0000000000000103 creatorid: 00000001\n",
        "utun4 tcp 198.18.200.2:51003 -> 203.0.113.88:443       ESTABLISHED:ESTABLISHED\n",
        "   age 00:00:06, expires in 23:59:54, 5:5 pkts, 500:500 bytes\n",
        "   id: 0000000000000104 creatorid: 00000001\n",
        "en1 tcp 192.168.127.5:51004 -> 198.51.100.9:443       ESTABLISHED:ESTABLISHED\n",
        "   age 00:00:05, expires in 23:59:55, 5:5 pkts, 500:500 bytes\n",
        "   id: 0000000000000105 creatorid: 00000001\n",
        "lo0 tcp 127.0.0.1:51005 -> 127.0.0.1:59200       ESTABLISHED:ESTABLISHED\n",
        "   age 00:00:04, expires in 23:59:56, 5:5 pkts, 500:500 bytes\n",
        "   id: 0000000000000106 creatorid: 00000001\n",
    );
    std::fs::write(&states_file, initial_states).unwrap();

    let extra = r#"
printf '%s\n' "$*" >> "$d/calls.log"
case "$*" in
    '-vv -s states')
        [ -f "$d/states.txt" ] && cat "$d/states.txt"
        exit 0 ;;
    '-i en0 -k 192.168.127.2 -k 203.0.113.55')
        /usr/bin/awk 'BEGIN{skip=0} /^en0 tcp 192\.168\.127\.2:51000 -> 203\.0\.113\.55:443/{skip=3} skip>0{skip--; next} {print}' "$d/states.txt" > "$d/states.tmp" && mv "$d/states.tmp" "$d/states.txt"
        echo 'killed 1 states from 1 sources and 1 destinations' >&2
        exit 0 ;;
    '-i en1 -k 192.168.127.4 -k 192.168.127.1')
        /usr/bin/awk 'BEGIN{skip=0} /^en1 tcp 192\.168\.127\.4:51002 -> 192\.168\.127\.1:80/{skip=3} skip>0{skip--; next} {print}' "$d/states.txt" > "$d/states.tmp" && mv "$d/states.tmp" "$d/states.txt"
        echo 'killed 1 states from 1 sources and 1 destinations' >&2
        exit 0 ;;
esac
"#;
    let tool = write_pfctl_stub(dir.path(), extra);
    let guard = Arc::new(Guard::new(Settings {
        support_dir: dir.path().to_owned(),
        boot: Some("B1".into()),
        grace: Duration::from_secs(120),
        pfctl: Some(tool.to_string_lossy().into_owned()),
    }));
    guard.owner_attached();
    let holder = guard.new_own_holder();
    assert!(guard.add_direct(&["198.51.100.9".into()]));

    let inputs = Inputs {
        tunnel_if: "utun4".into(),
        gateway_ips: vec!["192.168.127.254".into()],
        physical_if: "en0".into(),
        allow_networks: vec!["192.168.127.0/24".into()],
        direct_table: true,
        strict_dns: true,
        ..Inputs::default()
    };
    assert_eq!(guard.apply(&holder, false, &inputs), None);

    let calls = std::fs::read_to_string(&calls_file).unwrap();
    assert!(
        calls.contains("-i en0 -k 192.168.127.2 -k 203.0.113.55"),
        "entering blocking mode via Guard::apply must kill pre-existing forbidden physical state; calls:\n{calls}"
    );
    for kept in ["192.168.127.254", "192.168.127.1", "203.0.113.88", "198.51.100.9", "127.0.0.1"] {
        assert!(
            !calls.contains(&format!("-k {kept}")),
            "allowed state {kept} must be preserved; calls:\n{calls}"
        );
    }
    assert_eq!(guard.old_state_notice(), None);

    // Repeating apply with the same blocking allowlist must not re-scan states.
    let state_reads_before = calls.lines().filter(|l| *l == "-vv -s states").count();
    assert_eq!(guard.apply(&holder, false, &inputs), None);
    let calls_after_noop = std::fs::read_to_string(&calls_file).unwrap();
    let state_reads_after = calls_after_noop.lines().filter(|l| *l == "-vv -s states").count();
    assert_eq!(
        state_reads_after, state_reads_before,
        "steady-state reload without tightening must not re-scan PF states"
    );

    // Removing the LAN from allow_networks while blocking must kill the newly disallowed LAN state.
    assert!(!guard.update_held_allow_networks(&[]));
    let calls_after_shrink = std::fs::read_to_string(&calls_file).unwrap();
    assert!(
        calls_after_shrink.contains("-i en1 -k 192.168.127.4 -k 192.168.127.1"),
        "shrinking allow_networks while blocking must kill newly disallowed state; calls:\n{calls_after_shrink}"
    );
}

#[test]
fn audit_pf_restoring_blocking_anchor_clears_floating_states_via_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let states_file = dir.path().join("states.txt");
    let calls_file = dir.path().join("calls.log");
    let floating_state = concat!(
        "ALL tcp 192.168.127.2:52000 -> 203.0.113.55:443       ESTABLISHED:ESTABLISHED\n",
        "   age 00:00:20, expires in 23:59:40, 2:2 pkts, 120:120 bytes\n",
        "   id: 0000000000000201 creatorid: 00000001\n",
    );
    std::fs::write(&states_file, "").unwrap();
    std::fs::write(dir.path().join("enabled"), "1").unwrap();

    let tool = dir.path().join("pfctl-stub");
    std::fs::write(
        &tool,
        r#"#!/bin/sh
d=$(dirname "$0")
printf '%s\n' "$*" >> "$d/calls.log"
case "$*" in
    -E)
        echo 1 > "$d/enabled"
        echo "Token : 77" >&2 ;;
    '-s info')
        if [ -f "$d/enabled" ]; then echo 'Status: Enabled'; else echo 'Status: Disabled'; fi ;;
    '-a com.apple/300.AlwaysConnect -s rules')
        [ -f "$d/rules" ] && cat "$d/rules" ;;
    *" -f -")
        cat > "$d/rules" ;;
    '-vv -s states')
        [ -f "$d/states.txt" ] && cat "$d/states.txt" ;;
    '-i ALL -k 0.0.0.0/0')
        : > "$d/states.txt"
        echo 'killed 1 states from 1 sources and 0 destinations' >&2 ;;
    '-i ALL -k ::/0')
        echo 'killed 0 states from 0 sources and 0 destinations' >&2 ;;
esac
"#,
    )
    .unwrap();
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o700)).unwrap();

    let guard = Arc::new(Guard::new(Settings {
        support_dir: dir.path().to_owned(),
        boot: Some("B1".into()),
        grace: Duration::from_secs(120),
        pfctl: Some(tool.to_string_lossy().into_owned()),
    }));
    guard.owner_attached();
    let holder = guard.new_own_holder();
    let inputs = Inputs {
        tunnel_if: "utun4".into(),
        gateway_ips: vec!["192.168.127.254".into()],
        physical_if: "en0".into(),
        allow_networks: vec!["192.168.127.0/24".into()],
        ..Inputs::default()
    };
    assert_eq!(guard.apply(&holder, false, &inputs), None);

    // Simulate external `pfctl -d` plus a floating state created while PF was bypassed.
    std::fs::remove_file(dir.path().join("enabled")).unwrap();
    std::fs::write(&states_file, floating_state).unwrap();

    assert_eq!(guard.audit_pf(&holder), None);
    let calls = std::fs::read_to_string(&calls_file).unwrap();
    assert!(
        calls.contains("-i ALL -k 0.0.0.0/0"),
        "audit_pf restoring blocking rules must flush floating states via fallback; calls:\n{calls}"
    );
    assert_eq!(guard.old_state_notice(), None);
}

fn state_cleanup_stub(dir: &std::path::Path) -> (PathBuf, PathBuf, PathBuf) {
    let states_file = dir.join("states.txt");
    let calls_file = dir.join("calls.log");
    let extra = r#"
printf '%s\n' "$*" >> "$d/calls.log"
case "$*" in
    '-s rules')
        echo 'anchor "com.apple/300.AlwaysConnect" all'
        exit 0 ;;
    '-a com.apple/300.AlwaysConnect -s Anchors')
        exit 0 ;;
    '-vv -s states')
        if [ -f "$d/fail-states" ]; then exit 1; fi
        [ -f "$d/states.txt" ] && cat "$d/states.txt"
        exit 0 ;;
    '-i en0 -k '*)
        if [ -f "$d/fail-states" ]; then exit 1; fi
        args="$*"
        target="${args##*-k }"
        if [ "$target" = "0.0.0.0/0" ]; then
            /usr/bin/awk 'BEGIN{skip=0} /^en0 /{skip=3} skip>0{skip--; next} {print}' "$d/states.txt" > "$d/states.tmp" && mv "$d/states.tmp" "$d/states.txt"
            echo 'killed 1 states from 1 sources and 0 destinations' >&2
        elif [ "$target" = "::/0" ]; then
            echo 'killed 0 states from 0 sources and 0 destinations' >&2
        else
            /usr/bin/awk -v ip="$target" 'BEGIN{skip=0} /^en0 / && index($0, " -> " ip ":") > 0 {skip=3} skip>0{skip--; next} {print}' "$d/states.txt" > "$d/states.tmp" && mv "$d/states.tmp" "$d/states.txt"
            echo 'killed 1 states from 1 sources and 1 destinations' >&2
        fi
        exit 0 ;;
    '-k 0.0.0.0/0'|'-k ::/0')
        if [ -f "$d/fail-states" ]; then exit 1; fi
        : > "$d/states.txt"
        echo 'killed 1 states from 1 sources and 0 destinations' >&2
        exit 0 ;;
esac
"#;
    let tool = write_pfctl_stub(dir, extra);
    (tool, states_file, calls_file)
}

fn forbidden_en0_state(remote: &str) -> String {
    format!(
        "en0 tcp 192.168.127.2:53000 -> {remote}:443       ESTABLISHED:ESTABLISHED\n\
         \x20  age 00:00:15, expires in 23:59:45, 4:4 pkts, 400:800 bytes\n\
         \x20  id: 0000000000000301 creatorid: 00000001\n"
    )
}

/// R5-1 (Path A): Service restart adopting a saved hold (`adopt_at_start`) must
/// clear pre-existing physical states; and if that cleanup fails once, a later
/// `apply` / `take_over_held_set` must still retry instead of skipping because
/// `confirmed == true`.
#[test]
fn r5_1_adopt_at_start_clears_preexisting_states_and_retries_if_unconfirmed() {
    let dir = tempfile::tempdir().unwrap();
    let (tool, states_file, calls_file) = state_cleanup_stub(dir.path());
    let settings = || Settings {
        support_dir: dir.path().to_owned(),
        boot: Some("SAME_BOOT".into()),
        grace: Duration::from_secs(120),
        pfctl: Some(tool.to_string_lossy().into_owned()),
    };

    // Persist a connected-mode record (as before SIGKILL).
    let g1 = Arc::new(Guard::new(settings()));
    g1.owner_attached();
    let h1 = g1.new_own_holder();
    let conn_inputs = Inputs {
        tunnel_if: "utun4".into(),
        gateway_ips: vec!["192.168.127.254".into()],
        physical_if: "en0".into(),
        allow_networks: vec!["192.168.127.0/24".into()],
        direct_table: true,
        strict_dns: true,
        ..Inputs::default()
    };
    assert_eq!(g1.apply(&h1, true, &conn_inputs), None);

    // Restart with a pre-existing forbidden state on en0: adopt_at_start must clear it.
    std::fs::write(&states_file, forbidden_en0_state("203.0.113.55")).unwrap();
    std::fs::write(&calls_file, "").unwrap();
    let g2 = Arc::new(Guard::new(settings()));
    g2.adopt_at_start();
    let calls = std::fs::read_to_string(&calls_file).unwrap();
    assert!(
        calls.contains("-i en0 -k 192.168.127.2 -k 203.0.113.55"),
        "adopt_at_start must clear pre-existing physical state; calls:\n{calls}"
    );
    assert!(std::fs::read_to_string(&states_file).unwrap().trim().is_empty());
    assert_eq!(g2.old_state_notice(), None);

    // Second restart where state cleanup fails during adopt_at_start: flag must
    // stay false with OLD_STATE_NOTICE so the next blocking load retries and clears it.
    std::fs::write(&states_file, forbidden_en0_state("203.0.113.66")).unwrap();
    std::fs::write(dir.path().join("fail-states"), "").unwrap();
    let g3 = Arc::new(Guard::new(settings()));
    g3.adopt_at_start();
    assert_eq!(g3.old_state_notice().as_deref(), Some(OLD_STATE_NOTICE));
    std::fs::remove_file(dir.path().join("fail-states")).unwrap();
    std::fs::write(&calls_file, "").unwrap();
    g3.owner_attached();
    let h3 = g3.new_own_holder();
    let mut block_inputs = conn_inputs.clone();
    block_inputs.block_direct = true;
    assert_eq!(g3.apply(&h3, false, &block_inputs), None);
    let retry_calls = std::fs::read_to_string(&calls_file).unwrap();
    assert!(
        retry_calls.contains("-i en0 -k 192.168.127.2 -k 203.0.113.66"),
        "after unconfirmed adopt_at_start cleanup, next blocking apply must retry; calls:\n{retry_calls}"
    );
    assert_eq!(g3.old_state_notice(), None);
}

/// R5-1 (Path B): Login fallback installing empty-gateway protection via
/// `install_login` (without `verify_login`) must still clear pre-existing states.
#[test]
fn r5_1_install_login_empty_gateway_fallback_clears_preexisting_states() {
    let dir = tempfile::tempdir().unwrap();
    let (tool, states_file, calls_file) = state_cleanup_stub(dir.path());
    std::fs::write(&states_file, forbidden_en0_state("203.0.113.77")).unwrap();
    let guard = Arc::new(Guard::new(Settings {
        support_dir: dir.path().to_owned(),
        boot: Some("B1".into()),
        grace: Duration::from_secs(120),
        pfctl: Some(tool.to_string_lossy().into_owned()),
    }));
    guard.owner_attached();
    let holder = guard.new_own_holder();
    let empty_login = Inputs::login("en0", vec![], 443);
    assert_eq!(guard.install_login(&holder, &empty_login), Ok(()));
    let calls = std::fs::read_to_string(&calls_file).unwrap();
    assert!(
        calls.contains("-i en0 -k 192.168.127.2 -k 203.0.113.77"),
        "install_login (verify: false) empty-gateway fallback must clear pre-existing state; calls:\n{calls}"
    );
    assert!(std::fs::read_to_string(&states_file).unwrap().trim().is_empty());
}

/// R5-1 (Path C): Clearing split direct rules while blocking (`direct_table: true -> false`
/// with `block_direct` still `false`) removes `<ac_direct>` pass rules and must
/// invalidate the cleared flag so former direct-site states are killed.
#[test]
fn r5_1_clearing_direct_table_while_blocking_kills_former_direct_state() {
    let dir = tempfile::tempdir().unwrap();
    let (tool, states_file, calls_file) = state_cleanup_stub(dir.path());
    std::fs::write(&states_file, forbidden_en0_state("198.51.100.9")).unwrap();
    let guard = Arc::new(Guard::new(Settings {
        support_dir: dir.path().to_owned(),
        boot: Some("B1".into()),
        grace: Duration::from_secs(120),
        pfctl: Some(tool.to_string_lossy().into_owned()),
    }));
    guard.owner_attached();
    let holder = guard.new_own_holder();
    assert!(guard.add_direct(&["198.51.100.9".into()]));

    let with_direct = Inputs {
        tunnel_if: "utun4".into(),
        gateway_ips: vec!["192.168.127.254".into()],
        physical_if: "en0".into(),
        allow_networks: vec!["192.168.127.0/24".into()],
        direct_table: true,
        strict_dns: true,
        block_direct: false,
        ..Inputs::default()
    };
    assert_eq!(guard.apply(&holder, false, &with_direct), None);
    // 198.51.100.9 was allowed via <ac_direct>, so its state is still present.
    assert!(std::fs::read_to_string(&states_file).unwrap().contains("198.51.100.9"));

    // Now user clears all split direct rules: direct_table becomes false while block_direct stays false.
    std::fs::write(&calls_file, "").unwrap();
    let without_direct = Inputs {
        direct_table: false,
        block_direct: false,
        ..with_direct
    };
    assert_eq!(guard.apply(&holder, false, &without_direct), None);
    let calls = std::fs::read_to_string(&calls_file).unwrap();
    assert!(
        calls.contains("-i en0 -k 192.168.127.2 -k 198.51.100.9"),
        "turning direct_table true -> false while blocking must kill former direct state; calls:\n{calls}"
    );
    assert!(std::fs::read_to_string(&states_file).unwrap().trim().is_empty());
    assert!(guard.states_cleared_for_test());
}

/// R5-1 exhaustiveness guard: hardcodes every function in `network_guard` that
/// loads PF rules (`apply_locked` / `pf.load*`), fails if any new load entry
/// point is added without registration, and exercises every single one to prove
/// `states_cleared == true` and pre-existing physical states are actually killed.
#[test]
fn r5_1_every_blocking_load_entry_point_is_registered_and_clears_old_states() {
    const BLOCKING_ENTRY_POINTS: &[&str] = &[
        "adopt_at_start",
        "allow_login_flow",
        "apply",
        "apply_deadline_rules",
        "audit_pf",
        "expire_login_flow",
        "install_and_verify_login",
        "install_login",
        "login_networks_changed",
        "owner_lost",
        "refresh_bootstrap_dns",
        "refresh_proxy_interface",
        "set_direct_blocked",
        "take_over_held_set",
        "update_held_allow_networks",
    ];
    const INTERNAL_LOAD_HELPERS: &[&str] = &["apply_locked", "load_and_persist"];

    // 1. Source scan: every non-test function in network_guard that loads PF rules
    //    must be in BLOCKING_ENTRY_POINTS (or INTERNAL_LOAD_HELPERS).
    let sources = [
        include_str!("../network_guard.rs"),
        include_str!("login_flow.rs"),
        include_str!("login_deadline.rs"),
    ];
    let mut found = BTreeSet::new();
    for src in sources {
        let mut current_fn: Option<String> = None;
        for line in src.lines() {
            let trimmed = line.trim();
            if let Some(after_fn) = trimmed
                .strip_prefix("pub fn ")
                .or_else(|| trimmed.strip_prefix("pub(crate) fn "))
                .or_else(|| trimmed.strip_prefix("pub(super) fn "))
                .or_else(|| trimmed.strip_prefix("fn "))
            {
                let name = after_fn
                    .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .next()
                    .unwrap_or("")
                    .to_owned();
                if !name.is_empty() {
                    current_fn = Some(name);
                }
            }
            if trimmed.starts_with("//") {
                continue;
            }
            let calls_load = trimmed.contains("apply_locked(")
                || trimmed.contains(".pf.load(")
                || trimmed.contains(".pf.load_rules_only(")
                || trimmed.contains(".pf.load_rules_before(");
            if calls_load {
                if let Some(name) = current_fn.as_deref() {
                    if !INTERNAL_LOAD_HELPERS.contains(&name) {
                        found.insert(name.to_owned());
                    }
                }
            }
        }
    }
    let expected: BTreeSet<String> = BLOCKING_ENTRY_POINTS.iter().map(|s| (*s).to_owned()).collect();
    assert_eq!(
        found, expected,
        "network_guard PF load entry points changed; update BLOCKING_ENTRY_POINTS and cover the new entry point here"
    );

    // 2. Exercise every single entry point in BLOCKING_ENTRY_POINTS and verify
    //    `states_cleared == true` and pre-existing physical state was killed.
    let mut exercised: BTreeSet<&'static str> = BTreeSet::new();
    let new_fixture = || {
        let dir = tempfile::tempdir().unwrap();
        let (tool, states_file, calls_file) = state_cleanup_stub(dir.path());
        let mk_settings = || Settings {
            support_dir: dir.path().to_owned(),
            boot: Some("BOOT_EXHAUSTIVE".into()),
            grace: Duration::from_secs(120),
            pfctl: Some(tool.to_string_lossy().into_owned()),
        };
        let guard = Arc::new(Guard::new(mk_settings()));
        guard.owner_attached();
        let settings = mk_settings();
        (dir, settings, guard, states_file, calls_file)
    };
    let assert_cleared = |guard: &Guard, states_file: &Path, entry: &str| {
        assert!(
            guard.states_cleared_for_test(),
            "{entry}: states_cleared must be true after blocking load"
        );
        assert!(
            std::fs::read_to_string(states_file).unwrap_or_default().trim().is_empty(),
            "{entry}: pre-existing forbidden physical state must be killed"
        );
    };
    let tunnel_inputs = Inputs {
        tunnel_if: "utun4".into(),
        gateway_ips: vec!["192.168.127.254".into()],
        physical_if: "en0".into(),
        allow_networks: vec!["192.168.127.0/24".into()],
        direct_table: true,
        strict_dns: true,
        ..Inputs::default()
    };
    let login_inputs = Inputs::login("en0", vec!["192.168.127.254".into()], 443);

    // (1) apply (blocking) + steady-state zero-scan + connected/release reset
    {
        let (_dir, _s, guard, states_file, calls_file) = new_fixture();
        let holder = guard.new_own_holder();
        std::fs::write(&states_file, forbidden_en0_state("203.0.113.10")).unwrap();
        assert_eq!(guard.apply(&holder, false, &tunnel_inputs), None);
        assert_cleared(&guard, &states_file, "apply");
        exercised.insert("apply");

        // Steady-state reload must not scan states again.
        std::fs::write(&calls_file, "").unwrap();
        assert_eq!(guard.apply(&holder, false, &tunnel_inputs), None);
        let noop_calls = std::fs::read_to_string(&calls_file).unwrap();
        assert!(
            !noop_calls.contains("-vv -s states"),
            "steady-state apply must not scan states:\n{noop_calls}"
        );

        // Connected mode resets states_cleared to false; release also resets it.
        assert_eq!(guard.apply(&holder, true, &tunnel_inputs), None);
        assert!(!guard.states_cleared_for_test());
        assert_eq!(guard.apply(&holder, false, &tunnel_inputs), None);
        assert!(guard.states_cleared_for_test());
        guard.release(Some(&holder), reason::USER);
        assert!(!guard.states_cleared_for_test());
    }

    // (2) install_login (verify: false)
    {
        let (_dir, _s, guard, states_file, _calls) = new_fixture();
        let holder = guard.new_own_holder();
        std::fs::write(&states_file, forbidden_en0_state("203.0.113.11")).unwrap();
        assert_eq!(guard.install_login(&holder, &login_inputs), Ok(()));
        assert_cleared(&guard, &states_file, "install_login");
        exercised.insert("install_login");
    }

    // (3) install_and_verify_login (and verify no duplicate -vv -s states scan!)
    {
        let (_dir, _s, guard, states_file, calls_file) = new_fixture();
        let holder = guard.new_own_holder();
        std::fs::write(&states_file, forbidden_en0_state("203.0.113.12")).unwrap();
        assert_eq!(guard.install_and_verify_login(&holder, &login_inputs), Ok(true));
        assert_cleared(&guard, &states_file, "install_and_verify_login");
        // Clean path: clear_states reads before, rechecks before kill, reads after = 3 reads;
        // verify_login_locked sees states_cleared == true and does 0 extra reads.
        let calls = std::fs::read_to_string(&calls_file).unwrap();
        assert_eq!(
            calls.lines().filter(|l| *l == "-vv -s states").count(),
            3,
            "install_and_verify_login must not re-scan states in verify_login_locked; calls:\n{calls}"
        );
        exercised.insert("install_and_verify_login");
    }

    // (4) login_networks_changed (via update_login_networks shrinking allowlist)
    {
        let (_dir, _s, guard, states_file, _calls) = new_fixture();
        let holder = guard.new_own_holder();
        assert_eq!(guard.update_login_networks("directnet:203.0.113.0/24"), None);
        assert_eq!(guard.install_login(&holder, &login_inputs), Ok(()));
        std::fs::write(&states_file, forbidden_en0_state("203.0.113.13")).unwrap();
        assert_eq!(guard.update_login_networks(""), None);
        assert_cleared(&guard, &states_file, "login_networks_changed");
        exercised.insert("login_networks_changed");
    }

    // (5) audit_pf (after external pfctl -d)
    {
        let (dir, _s, guard, states_file, _calls) = new_fixture();
        let holder = guard.new_own_holder();
        assert_eq!(guard.apply(&holder, false, &tunnel_inputs), None);
        // Empty anchor simulates external flush -> audit_pf resets flag and clears.
        std::fs::write(dir.path().join("rules"), "").unwrap();
        std::fs::write(&states_file, forbidden_en0_state("203.0.113.14")).unwrap();
        assert_eq!(guard.audit_pf(&holder), None);
        assert_cleared(&guard, &states_file, "audit_pf");
        exercised.insert("audit_pf");
    }

    // (6) refresh_proxy_interface (retrying when prior cleanup left states_cleared = false)
    {
        let (dir, _s, guard, states_file, _calls) = new_fixture();
        let holder = guard.new_own_holder();
        std::fs::write(dir.path().join("fail-states"), "").unwrap();
        std::fs::write(&states_file, forbidden_en0_state("203.0.113.15")).unwrap();
        assert_eq!(guard.apply(&holder, false, &tunnel_inputs), None);
        assert!(!guard.states_cleared_for_test());
        std::fs::remove_file(dir.path().join("fail-states")).unwrap();
        assert!(guard.refresh_proxy_interface());
        assert_cleared(&guard, &states_file, "refresh_proxy_interface");
        exercised.insert("refresh_proxy_interface");
    }

    // (7) take_over_held_set (always resets flag and clears on takeover)
    {
        let (_dir, _s, guard, states_file, _calls) = new_fixture();
        let h1 = guard.new_own_holder();
        assert_eq!(guard.apply(&h1, false, &tunnel_inputs), None);
        assert!(guard.states_cleared_for_test());
        std::fs::write(&states_file, forbidden_en0_state("203.0.113.16")).unwrap();
        let h2 = guard.new_own_holder();
        assert!(matches!(
            guard.take_over_held_set(&h2, true, Some("192.168.127.254"), vec!["192.168.127.0/24".into()]),
            TakeOverOutcome::TakenOver { error: None, .. }
        ));
        assert_cleared(&guard, &states_file, "take_over_held_set");
        exercised.insert("take_over_held_set");
    }

    // (8) set_direct_blocked (closing <ac_direct>)
    {
        let (_dir, _s, guard, states_file, _calls) = new_fixture();
        let holder = guard.new_own_holder();
        assert!(guard.add_direct(&["203.0.113.17".into()]));
        std::fs::write(&states_file, forbidden_en0_state("203.0.113.17")).unwrap();
        assert_eq!(guard.apply(&holder, false, &tunnel_inputs), None);
        assert!(std::fs::read_to_string(&states_file).unwrap().contains("203.0.113.17"));
        assert!(matches!(
            guard.set_direct_blocked(&holder, true),
            DirectToggleOutcome::Applied(None)
        ));
        assert_cleared(&guard, &states_file, "set_direct_blocked");
        exercised.insert("set_direct_blocked");
    }

    // (9) update_held_allow_networks (shrinking allow_networks)
    {
        let (_dir, _s, guard, states_file, _calls) = new_fixture();
        let holder = guard.new_own_holder();
        let mut wide = tunnel_inputs.clone();
        wide.allow_networks = vec!["192.168.127.0/24".into(), "203.0.113.0/24".into()];
        std::fs::write(&states_file, forbidden_en0_state("203.0.113.18")).unwrap();
        assert_eq!(guard.apply(&holder, false, &wide), None);
        assert!(!guard.update_held_allow_networks(&["192.168.127.0/24".into()]));
        assert_cleared(&guard, &states_file, "update_held_allow_networks");
        exercised.insert("update_held_allow_networks");
    }

    // (10) refresh_bootstrap_dns (retrying when prior cleanup left states_cleared = false)
    {
        let (dir, _s, guard, states_file, _calls) = new_fixture();
        let holder = guard.new_own_holder();
        std::fs::write(dir.path().join("fail-states"), "").unwrap();
        std::fs::write(&states_file, forbidden_en0_state("203.0.113.19")).unwrap();
        assert_eq!(guard.apply(&holder, false, &tunnel_inputs), None);
        assert!(!guard.states_cleared_for_test());
        std::fs::remove_file(dir.path().join("fail-states")).unwrap();
        assert!(guard.refresh_bootstrap_dns("en0", &["192.168.127.1".into()]));
        assert_cleared(&guard, &states_file, "refresh_bootstrap_dns");
        exercised.insert("refresh_bootstrap_dns");
    }

    // (11) allow_login_flow, (12) expire_login_flow, (13) owner_lost
    {
        let (dir, _s, guard, states_file, _calls) = new_fixture();
        let holder = guard.new_own_holder();
        let flow = crate::relay::DatagramFlow {
            listener: 45030,
            source: std::net::SocketAddrV4::new(std::net::Ipv4Addr::new(192, 168, 127, 2), 54325),
            peer: std::net::SocketAddrV4::new(std::net::Ipv4Addr::new(192, 168, 127, 254), 443),
            interface: "en0".into(),
        };
        std::fs::write(dir.path().join("fail-states"), "").unwrap();
        std::fs::write(&states_file, forbidden_en0_state("203.0.113.20")).unwrap();
        assert_eq!(guard.install_login(&holder, &login_inputs), Ok(()));
        assert!(!guard.states_cleared_for_test());
        std::fs::remove_file(dir.path().join("fail-states")).unwrap();
        assert!(guard.allow_login_flow(&holder, &flow));
        assert_cleared(&guard, &states_file, "allow_login_flow");
        exercised.insert("allow_login_flow");

        std::fs::write(&states_file, forbidden_en0_state("203.0.113.21")).unwrap();
        assert!(guard.expire_login_flow(&holder, &flow));
        assert_cleared(&guard, &states_file, "expire_login_flow");
        exercised.insert("expire_login_flow");

        assert!(guard.allow_login_flow(&holder, &flow));
        std::fs::write(&states_file, forbidden_en0_state("203.0.113.22")).unwrap();
        assert!(guard.owner_lost(true));
        assert_cleared(&guard, &states_file, "owner_lost");
        exercised.insert("owner_lost");
        guard.release(None, reason::USER);
    }

    // (14) adopt_at_start (both tunnel and login records)
    {
        let (_dir, settings, guard, states_file, _calls) = new_fixture();
        let holder = guard.new_own_holder();
        assert_eq!(guard.apply(&holder, true, &tunnel_inputs), None);
        std::fs::write(&states_file, forbidden_en0_state("203.0.113.23")).unwrap();
        let restarted = Arc::new(Guard::new(settings));
        restarted.adopt_at_start();
        assert_cleared(&restarted, &states_file, "adopt_at_start");
        exercised.insert("adopt_at_start");
        restarted.release(None, reason::USER);
    }

    // (15) apply_deadline_rules (via arm_login_deadline + finish_login_deadline)
    {
        let (dir, _s, guard, states_file, _calls) = new_fixture();
        // arm_login_deadline requires the anchor to start empty.
        std::fs::write(dir.path().join("rules"), "").unwrap();
        let holder = guard.new_own_holder();
        let cutoff = login_deadline::uptime_ns().unwrap() + 2_000_000_000;
        let token = guard.arm_login_deadline(&holder, "en0", 443, cutoff);
        assert_ne!(token, 0);
        std::fs::write(&states_file, forbidden_en0_state("203.0.113.24")).unwrap();
        assert_eq!(
            guard.finish_login_deadline(token, vec!["192.168.127.254".into()]),
            Ok(())
        );
        assert_cleared(&guard, &states_file, "apply_deadline_rules");
        exercised.insert("apply_deadline_rules");
        guard.release(None, reason::USER);
    }

    let expected_static: BTreeSet<&'static str> = BLOCKING_ENTRY_POINTS.iter().copied().collect();
    assert_eq!(exercised, expected_static);
}

/// §169: a grace clock whose thread could not start.
struct GraceFixture {
    _dir: tempfile::TempDir,
    guard: Arc<Guard>,
    fired: Arc<std::sync::atomic::AtomicUsize>,
}

impl GraceFixture {
    fn new(grace: Duration) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let tool = write_pfctl_stub(dir.path(), "");
        let guard = Arc::new(Guard::new(Settings { support_dir: dir.path().to_owned(), boot: Some("B1".into()),
            grace, pfctl: Some(tool.to_string_lossy().into_owned()) }));
        let fired = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = Arc::clone(&fired);
        guard.set_on_grace_expired(Arc::new(move || { count.fetch_add(1, std::sync::atomic::Ordering::SeqCst); }));
        guard.owner_attached();
        let holder = guard.new_own_holder();
        let inputs = Inputs { tunnel_if: "utun5".into(), gateway_ips: vec!["192.0.2.1".into()], physical_if: "en0".into(), ..Inputs::default() };
        assert_eq!(guard.apply(&holder, false, &inputs), None);
        Self { _dir: dir, guard, fired }
    }

    fn fired(&self) -> usize { self.fired.load(std::sync::atomic::Ordering::SeqCst) }
    fn clock(&self) -> Option<Grace> { self.guard.state.lock().unwrap().grace }
    fn wait_fired(&self) {
        let limit = Instant::now() + Duration::from_secs(5);
        while self.fired() == 0 && Instant::now() < limit { std::thread::sleep(Duration::from_millis(5)); }
        assert_eq!(self.fired(), 1);
    }
}

#[test]
fn grace_without_a_thread_goes_on_with_the_time_left() {
    let f = GraceFixture::new(Duration::from_millis(600));
    crate::threads::fail_next("ac-guard-grace", 1);
    let left_at = Instant::now();
    assert!(f.guard.owner_lost(false));
    let armed = f.clock().expect("the clock runs even without a thread");
    assert!(!armed.ticking);
    std::thread::sleep(Duration::from_millis(200));
    f.guard.check_grace();
    let resumed = f.clock().expect("not released early");
    assert!(resumed.ticking);
    assert_eq!(resumed.deadline, armed.deadline, "still counts from when the App left");
    assert_eq!(f.fired(), 0, "not released early");
    f.wait_fired();
    assert!(left_at.elapsed() >= Duration::from_millis(600));
    assert!(f.guard.is_holding_locked(), "the clock itself never touches the rules");
}

#[test]
fn grace_ends_from_the_check_when_no_thread_ever_starts() {
    let f = GraceFixture::new(Duration::from_millis(80));
    crate::threads::fail_next("ac-guard-grace", usize::MAX);
    crate::threads::fail_next("ac-guard-release", usize::MAX);
    f.guard.owner_lost(false);
    f.guard.check_grace();
    assert_eq!(f.fired(), 0, "not released early");
    std::thread::sleep(Duration::from_millis(100));
    f.guard.check_grace();
    assert_eq!(f.fired(), 1);
    f.guard.check_grace();
    assert_eq!(f.fired(), 1, "one release per clock");
}

#[test]
fn grace_without_a_thread_stops_when_the_app_returns_or_the_hold_is_released() {
    for released in [false, true] {
        let f = GraceFixture::new(Duration::from_millis(80));
        crate::threads::fail_next("ac-guard-grace", 1);
        f.guard.owner_lost(false);
        if released { assert!(!f.guard.release(None, reason::USER)); } else { f.guard.owner_attached(); }
        std::thread::sleep(Duration::from_millis(100));
        f.guard.check_grace();
        assert!(f.clock().is_none());
        std::thread::sleep(Duration::from_millis(60));
        assert_eq!(f.fired(), 0, "released={released}");
    }
}

#[test]
fn a_grace_thread_does_nothing_after_the_release() {
    let f = GraceFixture::new(Duration::from_millis(120));
    f.guard.owner_lost(false);
    assert!(f.clock().is_some_and(|c| c.ticking));
    assert!(!f.guard.release(None, reason::USER));
    std::thread::sleep(Duration::from_millis(250));
    assert_eq!(f.fired(), 0);
    assert!(!f.guard.is_holding_locked());
}

#[test]
fn firewall_commands_work_when_no_helper_thread_starts() {
    let f = GraceFixture::new(Duration::from_secs(120));
    for name in ["ac-pfctl-in", "ac-pfctl-out", "ac-pfctl-err"] { crate::threads::fail_next(name, usize::MAX); }
    let rules = f._dir.path().join("rules");
    let holder = f.guard.new_own_holder();
    let inputs = Inputs { tunnel_if: "utun6".into(), gateway_ips: vec!["192.0.2.2".into()], physical_if: "en0".into(), ..Inputs::default() };
    assert_eq!(f.guard.apply(&holder, false, &inputs), None);
    assert!(std::fs::read_to_string(&rules).unwrap().contains("192.0.2.2"), "rules reached pfctl without a writer thread");
    assert!(!f.guard.release(None, reason::USER), "released without threads");
    assert_eq!(std::fs::read_to_string(&rules).unwrap(), "");
}

#[test]
fn closing_state_cleanup_allowlist_shrank_and_direct_table_flag_mutants_killed() {
    use std::os::unix::fs::PermissionsExt;

    // 1. Guard::allowlist_shrank: each of the 3 shrink conditions triggers independently;
    // unchanged or already-blocked returns false (kills 13:9, 16:13, 20:13, 20:17).
    let base = Inputs {
        tunnel_if: "utun4".into(),
        gateway_ips: vec!["198.51.100.1".into(), "198.51.100.2".into()],
        physical_if: "en0".into(),
        allow_networks: vec!["192.168.127.0/24".into()],
        direct_table: true,
        block_direct: false,
        ..Inputs::default()
    };
    assert!(!Guard::allowlist_shrank(&base, &base));

    let mut shrink_lan = base.clone();
    shrink_lan.allow_networks.clear();
    assert!(Guard::allowlist_shrank(&base, &shrink_lan), "removing an allow_network must shrink allowlist");

    let mut shrink_gw = base.clone();
    shrink_gw.gateway_ips.pop();
    assert!(Guard::allowlist_shrank(&base, &shrink_gw), "removing a gateway_ip must shrink allowlist");

    let mut enable_block_direct = base.clone();
    enable_block_direct.block_direct = true;
    assert!(Guard::allowlist_shrank(&base, &enable_block_direct), "false -> true block_direct must shrink allowlist");
    assert!(!Guard::allowlist_shrank(&enable_block_direct, &enable_block_direct), "true -> true block_direct is not a shrink");

    // 2. clear_blocking_states_locked with direct_table=false & block_direct=false must NOT
    // preserve stale state.direct entries (kills 36:62 `inputs.direct_table && !inputs.block_direct` -> `||`).
    let dir = tempfile::tempdir().unwrap();
    let calls_file = dir.path().join("calls.log");
    let states_file = dir.path().join("states.txt");
    let direct_state = "\
en0 tcp 192.168.127.2:55100 -> 203.0.113.9:443       ESTABLISHED:ESTABLISHED
   age 00:00:03, expires in 23:59:57, 4:4 pkts, 256:256 bytes
   id: 00000000000000aa creatorid: 01020304
";
    std::fs::write(&states_file, direct_state).unwrap();
    let tool = dir.path().join("pfctl-stub");
    std::fs::write(
        &tool,
        r#"#!/bin/sh
d=$(dirname "$0")
printf '%s\n' "$*" >> "$d/calls.log"
case "$*" in
    -E) echo "Token : 88" >&2 ;;
    '-s info') echo 'Status: Enabled' ;;
    '-vv -s states') [ -f "$d/states.txt" ] && cat "$d/states.txt" ;;
    '-i en0 -k '*)
        : > "$d/states.txt"
        echo 'killed 1 states from 1 sources and 1 destinations' >&2 ;;
    *" -f -") cat > /dev/null ;;
esac
"#,
    ).unwrap();
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o700)).unwrap();

    let guard = Arc::new(Guard::new(Settings {
        support_dir: dir.path().to_owned(),
        boot: Some("B1".into()),
        grace: Duration::from_secs(120),
        pfctl: Some(tool.to_string_lossy().into_owned()),
    }));
    {
        let mut st = guard.state.lock().unwrap();
        st.direct.insert("203.0.113.9".into());
        let inputs = Inputs {
            tunnel_if: "utun4".into(),
            gateway_ips: vec!["198.51.100.1".into()],
            physical_if: "en0".into(),
            allow_networks: vec!["192.168.127.0/24".into()],
            direct_table: false,
            block_direct: false,
            ..Inputs::default()
        };
        guard.ensure_blocking_states_cleared_default(&mut st, &inputs);
    }
    let calls = std::fs::read_to_string(&calls_file).unwrap_or_default();
    assert!(
        calls.contains("-i en0 -k 192.168.127.2 -k 203.0.113.9"),
        "direct_table=false must kill non-allowed state to 203.0.113.9 despite state.direct entry; calls:\n{calls}"
    );
}
