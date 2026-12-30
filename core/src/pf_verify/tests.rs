use super::*;
use std::collections::VecDeque;

fn kernel(read: &[&str], stdout: &str) -> (Vec<String>, Result<PfOutput, ()>) {
    (
        read.iter().map(|arg| (*arg).to_owned()).collect(),
        Ok(PfOutput {
            stdout: stdout.to_owned(),
            stderr: String::new(),
        }),
    )
}

fn main_rules(text: &str) -> (Vec<String>, Result<PfOutput, ()>) {
    kernel(&["-s", "rules"], text)
}

fn anchor_rules(path: &str, text: &str) -> (Vec<String>, Result<PfOutput, ()>) {
    kernel(&["-a", path, "-s", "rules"], text)
}

fn run_steps<T>(
    steps: impl IntoIterator<Item = (Vec<String>, Result<PfOutput, ()>)>,
    action: impl FnOnce(&mut dyn FnMut(&[&str]) -> Result<PfOutput, ()>) -> T,
) -> T {
    let mut steps = VecDeque::from_iter(steps);
    let result = action(&mut |args| {
        let (expected, output) = steps
            .pop_front()
            .unwrap_or_else(|| panic!("unexpected pfctl call {args:?}"));
        assert_eq!(args, expected);
        output
    });
    assert!(steps.is_empty(), "expected another pfctl call");
    result
}

#[test]
fn wildcard_children_follow_kernel_order_and_later_rules_are_irrelevant() {
    let steps = [
        main_rules(
            "scrub-anchor \"com.apple/*\" all fragment reassemble\n\
                    anchor \"vendor.vpn\" all\nanchor \"com.apple/*\" all\npass out quick all",
        ),
        anchor_rules(
            "vendor.vpn",
            "block in quick all\npass out all label \"decoy quick text\"",
        ),
        kernel(
            &["-a", "com.apple", "-s", "Anchors"],
            "400.Later\ncom.apple/300.AlwaysConnect\n100.Earlier",
        ),
        anchor_rules("com.apple/100.Earlier", "block out all"),
    ];
    assert_eq!(run_steps(steps, |run| verify_rule_chain(run)), Ok(()));
}

#[test]
fn detects_quick_pass_in_main_vendor_and_earlier_wildcard_child() {
    let main = "anchor \"vendor.vpn\" all\nanchor \"com.apple/*\" all";
    for steps in [
        vec![main_rules(
            "pass out log (all) quick on en0 all\nanchor \"com.apple/*\" all",
        )],
        vec![main_rules("pass in quick all\nanchor \"com.apple/*\" all")],
        vec![
            main_rules(main),
            anchor_rules("vendor.vpn", "pass quick inet all"),
        ],
        vec![
            main_rules(main),
            anchor_rules("vendor.vpn", ""),
            kernel(
                &["-a", "com.apple", "-s", "Anchors"],
                "300.AlwaysConnect\n100.Earlier",
            ),
            anchor_rules("com.apple/100.Earlier", "anchor \"Nested\" all"),
            anchor_rules("com.apple/100.Earlier/Nested", "pass out quick all"),
        ],
    ] {
        assert_eq!(
            run_steps(steps, |run| verify_rule_chain(run)),
            Err(RuleChainError::EarlierQuickPass)
        );
    }
}

#[test]
fn rules_require_a_reachable_unconditional_anchor_and_successful_reads() {
    for (text, expected) in [
        ("pass out all", Err(RuleChainError::AnchorUnreachable)),
        (
            "anchor \"com.apple/300.AlwaysConnect\" out on en0 all",
            Err(RuleChainError::UnrecognizedRules),
        ),
        (
            "anchor \"com.apple/300.AlwaysConnect\" in all",
            Err(RuleChainError::UnrecognizedRules),
        ),
        (
            "block drop out quick all",
            Err(RuleChainError::EarlierQuickBlock),
        ),
        (
            "anchor \"/com.apple/300.AlwaysConnect\" out from any to any",
            Ok(()),
        ),
    ] {
        assert_eq!(
            run_steps([main_rules(text)], |run| verify_rule_chain(run)),
            expected
        );
    }
    assert_eq!(
        run_steps(
            [
                main_rules("anchor \"com.apple\" all"),
                anchor_rules("com.apple", "anchor \"300.AlwaysConnect\" all"),
            ],
            |run| verify_rule_chain(run)
        ),
        Ok(())
    );
    assert_eq!(
        run_steps(
            [
                main_rules("anchor \"com.apple\" all"),
                anchor_rules("com.apple", "anchor \"*\" all"),
                kernel(&["-a", "com.apple", "-s", "Anchors"], ""),
            ],
            |run| verify_rule_chain(run)
        ),
        Err(RuleChainError::AnchorUnreachable)
    );
    assert_eq!(
        verify_rule_chain(|_| Err::<PfOutput, _>(())),
        Err(RuleChainError::ReadFailed)
    );
}

fn policy() -> BlockingPolicy {
    BlockingPolicy::new(
        "en0",
        &["203.0.113.1".into(), "2001:db8:1::1".into()],
        443,
        &["192.0.2.0/24".into(), "2001:db8:2::/64".into()],
    )
    .unwrap()
}

fn row(id: u64, head: &str) -> String {
    format!(
        "{head}\n   age 00:00:01, expires in 00:02:00, 0:0 pkts, 0:0 bytes, rule 8\n\
             \x20  id: {id:016x} creatorid: 00000001\n"
    )
}

fn states(rows: &str) -> (Vec<String>, Result<PfOutput, ()>) {
    kernel(&["-vv", "-s", "states"], rows)
}

fn kill(
    interface: &str,
    from: &str,
    to: &str,
    killed: usize,
) -> (Vec<String>, Result<PfOutput, ()>) {
    (["-i", interface, "-k", from, "-k", to].map(str::to_owned).to_vec(), Ok(PfOutput {
        stdout: String::new(),
        stderr: format!("No ALTQ support in kernel\nkilled {killed} states from 1 sources and 1 destinations\n"),
    }))
}

#[test]
fn preserves_bound_loopback_and_exact_outbound_allowances() {
    let permitted = [
        "lo0 tcp 127.0.0.1:54000 -> 127.0.0.1:8000 ESTABLISHED:ESTABLISHED",
        "en0 tcp 192.0.2.2:54000 -> 203.0.113.1:443 ESTABLISHED:ESTABLISHED",
        "en0 tcp 192.0.2.2:54000 -> 192.0.2.4:22 ESTABLISHED:ESTABLISHED",
        "en0 udp 0.0.0.0:68 -> 255.255.255.255:67 SINGLE:NO_TRAFFIC",
        "en0 udp 192.0.2.2:5353 -> 224.0.0.251:5353 SINGLE:NO_TRAFFIC",
        "en0 udp fe80::1%en0[5353] -> ff02::fb[5353] SINGLE:NO_TRAFFIC",
        "en0 udp fe80::2[546] -> ff02::1:2[547] SINGLE:NO_TRAFFIC",
        "en0 icmp6 fe80::1 -> ff02::1 0:0",
        "en0 tcp [fe80::1]:60000 -> [fe80::2]:22 ESTABLISHED:ESTABLISHED",
    ]
    .iter()
    .enumerate()
    .map(|(i, head)| row(i as u64 + 1, head))
    .collect::<String>();
    assert_eq!(
        run_steps([states(&permitted)], |run| clear_states(&policy(), run)),
        Ok(())
    );
    // The gateway passes over TCP only; its own UDP state is an old session's.
    let datagram = row(99, "en0 udp 2001:db8:2::2[54000] -> 2001:db8:1::1[443] MULTIPLE:MULTIPLE");
    assert_eq!(
        run_steps([states(&datagram)], |run| check_states(&policy(), run)),
        Err(StateError::BlockedStateRemains)
    );
}

#[test]
fn cleans_only_unique_bound_blocked_state_and_reads_back() {
    let allowed = row(
        1,
        "lo0 tcp 127.0.0.1:54001 -> 127.0.0.1:443 ESTABLISHED:ESTABLISHED",
    );
    let blocked = row(
        2,
        "en0 tcp 192.0.2.2:54000 -> 198.51.100.1:443 ESTABLISHED:ESTABLISHED",
    );
    let before = format!("{allowed}{blocked}");
    assert_eq!(
        run_steps(
            [
                states(&before),
                states(&before),
                kill("en0", "192.0.2.2", "198.51.100.1", 1),
                states(&allowed),
            ],
            |run| clear_states(&policy(), run)
        ),
        Ok(())
    );
}

#[test]
fn existing_unverified_tunnel_is_retained_but_never_confirms_a_cold_login() {
    let active = row(3, "utun2 tcp 192.0.2.2:54001 -> 198.51.100.1:443 ESTABLISHED:ESTABLISHED");
    assert_eq!(run_steps([states(&active)], |run| clear_states(&policy(), run)),
               Err(StateError::UnknownInterface));
}

#[test]
fn dns_barrier_precedes_lan_gateway_and_link_local_permissions() {
    for remote in ["192.0.2.4:53", "203.0.113.1:53", "fe80::1[53]"] {
        let local = if remote.contains('[') {
            "2001:db8:2::2[60000]"
        } else {
            "192.0.2.2:60000"
        };
        let content = row(1, &format!("en0 udp {local} -> {remote} SINGLE:NO_TRAFFIC"));
        assert_eq!(
            run_steps([states(&content)], |run| check_states(&policy(), run)),
            Err(StateError::BlockedStateRemains)
        );
    }
}

#[test]
fn selector_reverses_inbound_and_canonicalizes_ipv6() {
    let content = row(
        1,
        "en0 tcp 2001:0db8:2::2[54000] <- 2001:db8:3::1[33] ESTABLISHED:ESTABLISHED",
    );
    assert_eq!(
        run_steps(
            [
                states(&content),
                states(&content),
                kill("en0", "2001:db8:3::1", "2001:db8:2::2", 1),
                states(""),
            ],
            |run| clear_states(&policy(), run)
        ),
        Ok(())
    );
}

#[test]
fn ambiguous_address_pair_or_hidden_translation_never_issues_a_kill() {
    let blocked = row(
        1,
        "en0 tcp 192.0.2.2:54000 -> 198.51.100.1:443 ESTABLISHED:ESTABLISHED",
    );
    for other in [
        "en0 tcp 192.0.2.2:54001 -> 198.51.100.1:33 ESTABLISHED:ESTABLISHED",
        "en0 tcp 192.0.2.2:54001 -> 203.0.113.1:443 ESTABLISHED:ESTABLISHED",
        "en0 tcp 198.51.100.1:33 <- 203.0.113.1:443 ESTABLISHED:ESTABLISHED",
    ] {
        let content = format!("{blocked}{}", row(2, other));
        assert_eq!(
            run_steps([states(&content)], |run| clear_states(&policy(), run)),
            Err(StateError::AmbiguousSelector)
        );
    }
    let translated = row(
        1,
        "en0 tcp 192.0.2.3:54000 -> 192.0.2.2:54001 -> 198.51.100.1:443 ESTABLISHED:ESTABLISHED",
    );
    assert_eq!(
        run_steps([states(&translated)], |run| clear_states(
            &policy(),
            run
        )),
        Err(StateError::TranslatedState)
    );
}

/// Wi-Fi and a cable in use at once (§135.1): the login may be under way on
/// either card; everything else on the second one goes.
#[test]
fn a_second_card_keeps_only_the_gateway() {
    let on = |remote: &str| row(1, &format!("en7 tcp 192.0.2.9:54000 -> {remote} ESTABLISHED:ESTABLISHED"));
    let gateway = on("203.0.113.1:443");
    assert_eq!(run_steps([states(&gateway)], |run| check_states(&policy(), run)), Ok(()));
    // Even the first card's own local network: the rules bind it to that card.
    for remote in ["198.51.100.1:443", "192.0.2.4:22"] {
        assert_eq!(run_steps([states(&on(remote))], |run| check_states(&policy(), run)),
                   Err(StateError::BlockedStateRemains), "{remote}");
    }
}

#[test]
fn unrecognized_or_unconfirmed_rows_do_not_certify_protection() {
    let blocked = row(
        1,
        "en0 tcp 192.0.2.2:54000 -> 198.51.100.1:443 ESTABLISHED:ESTABLISHED",
    );
    let malformed = format!("{blocked}en0 tcp unexpected");
    assert_eq!(
        run_steps([states(&malformed)], |run| clear_states(
            &policy(),
            run
        )),
        Err(StateError::UnrecognizedState)
    );
    for (interface, error) in [
        ("all", StateError::FloatingState),
        ("bridge9", StateError::UnknownInterface),
    ] {
        let content = row(
            1,
            &format!("{interface} tcp 192.0.2.2:54000 -> 198.51.100.1:443 ESTABLISHED:ESTABLISHED"),
        );
        assert_eq!(
            run_steps([states(&content)], |run| clear_states(&policy(), run)),
            Err(error)
        );
    }
    assert_eq!(
        clear_states(&policy(), |_| Err::<PfOutput, _>(())),
        Err(StateError::ReadFailed)
    );
    assert_eq!(
        clear_states(&policy(), |_| Ok::<_, ()>(PfOutput {
            stdout: String::new(),
            stderr: "pfctl: DIOCGETSTATES: Permission denied".to_owned(),
        })),
        Err(StateError::ReadFailed)
    );
}

#[test]
fn replacement_multiple_kills_and_residual_states_are_failures() {
    let head = "en0 tcp 192.0.2.2:54000 -> 198.51.100.1:443 ESTABLISHED:ESTABLISHED";
    let original = row(1, head);
    let replacement = row(2, head);
    assert_eq!(
        run_steps([states(&original), states(&replacement)], |run| {
            clear_states(&policy(), run)
        }),
        Err(StateError::StateChanged)
    );
    assert_eq!(
        run_steps(
            [
                states(&original),
                states(&original),
                kill("en0", "192.0.2.2", "198.51.100.1", 2),
            ],
            |run| clear_states(&policy(), run)
        ),
        Err(StateError::DeleteFailed)
    );
    assert_eq!(
        run_steps(
            [
                states(&original),
                states(&original),
                kill("en0", "192.0.2.2", "198.51.100.1", 0),
                states(&original),
            ],
            |run| clear_states(&policy(), run)
        ),
        Err(StateError::BlockedStateRemains)
    );
}

fn flush_kill(interface: Option<&str>, family: &str, killed: usize) -> (Vec<String>, Result<PfOutput, ()>) {
    let mut args: Vec<String> = Vec::new();
    if let Some(interface) = interface {
        args.extend(["-i".to_owned(), interface.to_owned()]);
    }
    args.extend(["-k".to_owned(), family.to_owned()]);
    (args, Ok(PfOutput {
        stdout: String::new(),
        stderr: format!("No ALTQ support in kernel\nkilled {killed} states from 1 sources and 0 destinations\n"),
    }))
}

/// Rows as macOS prints them with a VM's NAT running (2026-12-04): floating
/// states under `ALL`, translated triples and `~` address marks. The exact
/// parser rejects this table; the fallback only needs interfaces and ages.
fn vm_nat_table(age: &str) -> String {
    format!(
        "lo0 tcp 127.0.0.1:50001 <- 198.19.128.4:443 <- 127.0.0.1:50002       ESTABLISHED:ESTABLISHED\n\
         \x20  [1000 + 2000] wscale 6  [3000 + 4000] wscale 6\n\
         \x20  age 05:00:00, expires in 19:00:00, 16:16 pkts, 100:100 bytes, anchor 1\n\
         \x20  id: 0000000000000011 creatorid: 00000001\n\
         ALL udp 192.168.64.2:123 -> 192.0.2.2:50004 -> ~198.51.100.5:123       MULTIPLE:MULTIPLE\n\
         \x20  age {age}, expires in 00:00:30, 1:1 pkts, 76:76 bytes\n\
         \x20  id: 0000000000000012 creatorid: 00000001\n\
         en0 tcp 192.0.2.2:50003 -> 203.0.113.9:8443       ESTABLISHED:ESTABLISHED\n\
         \x20  [1 + 2]  [3 + 4]\n\
         \x20  age {age}, expires in 23:00:00, 1:1 pkts, 1:1 bytes\n\
         \x20  id: 0000000000000013 creatorid: 00000001\n"
    )
}

#[test]
fn whole_table_fallback_clears_every_interface_but_loopback() {
    let table = vm_nat_table("06:56:54");
    assert_eq!(
        run_steps([states(&table)], |run| clear_states(&policy(), run)),
        Err(StateError::UnrecognizedState),
        "the exact cleanup must still refuse this table"
    );
    let only_loopback = row(1, "lo0 tcp 127.0.0.1:50001 <- 198.19.128.4:443 <- 127.0.0.1:50002 ESTABLISHED:ESTABLISHED");
    assert_eq!(
        run_steps(
            [
                states(&table),
                flush_kill(Some("ALL"), "0.0.0.0/0", 1),
                flush_kill(Some("ALL"), "::/0", 0),
                flush_kill(Some("en0"), "0.0.0.0/0", 1),
                flush_kill(Some("en0"), "::/0", 0),
                states(&only_loopback),
            ],
            |run| flush_states(run)
        ),
        Ok(())
    );
}

#[test]
fn whole_table_fallback_accepts_states_created_after_the_kill() {
    let table = vm_nat_table("06:56:54");
    // A DHCP renewal or LAN reply allowed by the strict rules right after.
    let fresh = vm_nat_table("00:00:00");
    assert_eq!(
        run_steps(
            [
                states(&table),
                flush_kill(Some("ALL"), "0.0.0.0/0", 1),
                flush_kill(Some("ALL"), "::/0", 0),
                flush_kill(Some("en0"), "0.0.0.0/0", 1),
                flush_kill(Some("en0"), "::/0", 0),
                states(&fresh),
            ],
            |run| flush_states(run)
        ),
        Ok(())
    );
}

#[test]
fn whole_table_fallback_reports_survivors_and_failed_kills() {
    let table = vm_nat_table("06:56:54");
    let steps = vec![
        states(&table),
        flush_kill(Some("ALL"), "0.0.0.0/0", 0),
        flush_kill(Some("ALL"), "::/0", 0),
        flush_kill(Some("en0"), "0.0.0.0/0", 0),
        flush_kill(Some("en0"), "::/0", 0),
        states(&table),
    ];
    assert_eq!(run_steps(steps, |run| flush_states(run)), Err(FlushError::Survivors(2)));

    let refused = (["-i", "ALL", "-k", "0.0.0.0/0"].map(str::to_owned).to_vec(), Ok(PfOutput {
        stdout: String::new(),
        stderr: "pfctl: Operation not permitted\n".to_owned(),
    }));
    assert_eq!(
        run_steps([states(&table), refused], |run| flush_states(run)),
        Err(FlushError::KillFailed)
    );
}

#[test]
fn whole_table_fallback_without_a_readable_table_clears_everything() {
    let unreadable = (["-vv", "-s", "states"].map(str::to_owned).to_vec(), Err(()));
    assert_eq!(
        run_steps(
            [
                unreadable,
                flush_kill(None, "0.0.0.0/0", 3),
                flush_kill(None, "::/0", 0),
                states(""),
            ],
            |run| flush_states(run)
        ),
        Ok(())
    );
}

/// Real pf on the CI runner (DESIGN §94.2): a floating state is listed
/// under `ALL`, and the whole-table fallback removes it. The rule is loaded
/// in a test anchor and limited to one loopback port.
#[cfg(target_os = "macos")]
#[test]
#[ignore = "requires an isolated macOS CI runner with root"]
fn runner_real_floating_state_flush() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::process::{Command, Stdio};
    assert_eq!(unsafe { libc::geteuid() }, 0);
    assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
    const ANCHOR: &str = "com.apple/299.AlwaysConnectFlushTest";
    let pfctl = |args: &[&str]| -> Result<PfOutput, std::io::Error> {
        let out = crate::child_io::output(Command::new("/sbin/pfctl").args(args))?;
        Ok(PfOutput {
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    };
    if !pfctl(&["-s", "Anchors"]).unwrap().stdout.contains("com.apple") {
        pfctl(&["-f", "/etc/pf.conf"]).unwrap();
    }
    let enabled = pfctl(&["-E"]).unwrap();
    let token = enabled.stderr.lines()
        .find_map(|line| line.strip_prefix("Token : ").map(str::to_owned))
        .expect("pf enable token");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let rule = format!("pass out quick on lo0 proto tcp from any to 127.0.0.1 port {port} keep state (floating)\n");
    let mut load = crate::child_io::spawn(Command::new("/sbin/pfctl").args(["-a", ANCHOR, "-o", "none", "-f", "-"])
        .stdin(Stdio::piped())).unwrap();
    load.stdin.take().unwrap().write_all(rule.as_bytes()).unwrap();
    assert!(load.wait().unwrap().success());
    let finish = || {
        let _ = pfctl(&["-a", ANCHOR, "-F", "all"]);
        let _ = pfctl(&["-X", &token]);
    };
    let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let (mut server, _) = listener.accept().unwrap();
    client.write_all(b"ping").unwrap();
    server.read_exact(&mut [0; 4]).unwrap();
    let floating = |table: &str| table.lines()
        .any(|line| line.starts_with("ALL tcp") && line.contains(&format!(":{port} ")));
    let before = pfctl(&["-vv", "-s", "states"]).unwrap().stdout;
    if !floating(&before) {
        finish();
        panic!("no floating state listed under ALL for the test port");
    }
    std::thread::sleep(std::time::Duration::from_secs(3));
    let result = flush_states(pfctl);
    let after = pfctl(&["-vv", "-s", "states"]).unwrap().stdout;
    finish();
    assert_eq!(result, Ok(()));
    assert!(!floating(&after), "the floating state survived the flush");
}

#[test]
fn tunnel_blocking_policy_preserves_tunnels_gateway_lan_direct_and_kills_public_and_dns() {
    let tunnel_policy = BlockingPolicy::for_tunnel(
        "en0",
        &["192.0.2.10".into()],
        &["192.168.127.0/24".into()],
        &["198.51.100.9".into()],
    )
    .unwrap();
    let kept = concat_rows([
        row(1, "lo0 tcp 127.0.0.1:50001 -> 127.0.0.1:59200 ESTABLISHED:ESTABLISHED"),
        row(2, "utun4 tcp 198.18.200.2:50002 -> 203.0.113.88:443 ESTABLISHED:ESTABLISHED"),
        row(3, "en0 udp 192.168.127.2:50003 -> 192.0.2.10:443 MULTIPLE:MULTIPLE"),
        row(4, "en1 tcp 192.168.127.3:50004 -> 192.168.127.1:80 ESTABLISHED:ESTABLISHED"),
        row(5, "en1 tcp 192.168.127.4:50005 -> 198.51.100.9:443 ESTABLISHED:ESTABLISHED"),
    ]);
    assert_eq!(
        run_steps([states(&kept)], |run| clear_states(&tunnel_policy, run)),
        Ok(())
    );

    // Distinct local IP on en0 so unique_selector permits exact per-pair kill
    // (when multiple states share a local IP on en0, clear_states returns
    // AmbiguousSelector and NetworkGuard falls back to flush_states).
    let kept_other_if = concat_rows([
        row(1, "lo0 tcp 127.0.0.1:50001 -> 127.0.0.1:59200 ESTABLISHED:ESTABLISHED"),
        row(2, "utun4 tcp 198.18.200.2:50002 -> 203.0.113.88:443 ESTABLISHED:ESTABLISHED"),
        row(4, "en1 tcp 192.168.127.3:50004 -> 192.168.127.1:80 ESTABLISHED:ESTABLISHED"),
    ]);
    let forbidden_https = row(6, "en0 tcp 192.168.127.2:50006 -> 203.0.113.55:443 ESTABLISHED:ESTABLISHED");
    let forbidden_dns = row(7, "en0 udp 192.168.127.2:50007 -> 192.168.127.1:53 MULTIPLE:MULTIPLE");
    let table_https = format!("{kept_other_if}{forbidden_https}");
    assert_eq!(
        run_steps(
            [
                states(&table_https),
                states(&table_https),
                kill("en0", "192.168.127.2", "203.0.113.55", 1),
                states(&kept_other_if),
            ],
            |run| clear_states(&tunnel_policy, run),
        ),
        Ok(())
    );
    let table_dns = format!("{kept_other_if}{forbidden_dns}");
    assert_eq!(
        run_steps(
            [
                states(&table_dns),
                states(&table_dns),
                kill("en0", "192.168.127.2", "192.168.127.1", 1),
                states(&kept_other_if),
            ],
            |run| clear_states(&tunnel_policy, run),
        ),
        Ok(())
    );
}

fn concat_rows<const N: usize>(rows: [String; N]) -> String {
    rows.concat()
}

#[test]
fn closing_pf_verify_states_mutants_killed() {
    // 1. BlockingPolicy::for_tunnel interface validation + is_utun/local_interface boundaries.
    for bad_if in ["", "aaaaaaaaaaaaaaaa", "en0!", "all", "lo0", "utun0", "utun12"] {
        assert!(
            BlockingPolicy::for_tunnel(bad_if, &[], &[], &[]).is_err(),
            "for_tunnel must reject interface {bad_if:?}"
        );
    }
    // `utun` with non-digit suffix is not a utun interface, so for_tunnel accepts it (kills is_utun && -> ||).
    assert!(BlockingPolicy::for_tunnel("utunx", &[], &[], &[]).is_ok());

    let policy = BlockingPolicy::for_tunnel(
        "en0",
        &["192.0.2.10".into()],
        &["fd00:1234::/32".into()],
        &[],
    )
    .unwrap();

    // 2. IPv4 DHCP/mDNS + IPv6 link-local/ICMPv6/mDNS/DHCPv6 + IPv6 CIDR Network::contains.
    let allowed_rows = [
        row(1, "en0 udp 192.168.127.2:68 -> 192.168.127.1:67 MULTIPLE:MULTIPLE"),
        row(2, "en0 udp 192.168.127.2:5353 -> 224.0.0.251:5353 MULTIPLE:MULTIPLE"),
        row(3, "en0 tcp fe80::2[50000] -> fe80::1[443] ESTABLISHED:ESTABLISHED"),
        row(4, "en0 ipv6-icmp fe80::2 -> ff02::1 MULTIPLE:MULTIPLE"),
        row(5, "en0 udp fe80::2[5353] -> ff02::fb[5353] MULTIPLE:MULTIPLE"),
        row(6, "en0 udp fe80::2[546] -> ff02::1:2[547] MULTIPLE:MULTIPLE"),
        row(7, "en0 tcp fd00:1234::2[50001] -> fd00:1234:abcd::1[443] ESTABLISHED:ESTABLISHED"),
    ];
    for r in &allowed_rows {
        assert_eq!(
            run_steps([states(r)], |run| check_states(&policy, run)),
            Ok(()),
            "must preserve allowed state:\n{r}"
        );
    }

    let blocked_rows = [
        row(11, "en0 tcp 192.168.127.2:68 -> 192.168.127.1:67 ESTABLISHED:ESTABLISHED"),
        row(12, "en0 udp 192.168.127.2:69 -> 192.168.127.1:67 MULTIPLE:MULTIPLE"),
        row(13, "en0 udp 192.168.127.2:68 -> 192.168.127.1:68 MULTIPLE:MULTIPLE"),
        row(14, "en0 udp 192.168.127.2:5353 -> 224.0.0.251:5354 MULTIPLE:MULTIPLE"),
        row(15, "en0 udp 192.168.127.2:5353 -> 224.0.0.252:5353 MULTIPLE:MULTIPLE"),
        row(16, "en0 tcp fe80::2[50002] -> ff02::1[443] ESTABLISHED:ESTABLISHED"),
        row(17, "en0 udp fe80::2[5353] -> ff02::fb[5354] MULTIPLE:MULTIPLE"),
        row(18, "en0 udp 2001:db8::2[546] -> ff02::1:2[547] MULTIPLE:MULTIPLE"),
        row(19, "en0 udp fe80::2[545] -> ff02::1:2[547] MULTIPLE:MULTIPLE"),
        row(20, "en0 udp fe80::2[546] -> ff02::1:2[548] MULTIPLE:MULTIPLE"),
        row(21, "en0 tcp fd00:1234::2[50003] -> fd00:9999::1[443] ESTABLISHED:ESTABLISHED"),
    ];
    for r in &blocked_rows {
        assert_eq!(
            run_steps([states(r)], |run| check_states(&policy, run)),
            Err(StateError::BlockedStateRemains),
            "must reject blocked state:\n{r}"
        );
    }

    // 3. flush_states age calculation (hours*3600 + minutes*60 + seconds), fresh vs stale survivor,
    // and kill_succeeded rejecting extra stderr diagnostic lines.
    let kill_if = |iface: &str, fam: &str, extra: &str| {
        (
            ["-i", iface, "-k", fam].map(str::to_owned).to_vec(),
            Ok(PfOutput {
                stdout: String::new(),
                stderr: format!("killed 1 states from 1 sources and 1 destinations\n{extra}"),
            }),
        )
    };
    for age in ["01:00:00", "00:01:00", "00:00:05"] {
        let stale = format!(
            "en0 tcp 192.168.127.2:50000 -> 203.0.113.9:443 ESTABLISHED:ESTABLISHED\n\
             \x20  age {age}, expires in 00:02:00, 1:1 pkts, 64:64 bytes\n\
             \x20  id: 0000000000000099 creatorid: 00000001\n"
        );
        assert_eq!(
            run_steps(
                [
                    states(&stale),
                    kill_if("en0", "0.0.0.0/0", ""),
                    kill_if("en0", "::/0", ""),
                    states(&stale),
                ],
                |run| flush_states(run),
            ),
            Err(FlushError::Survivors(1)),
            "age {age} must exceed 1s survivor window"
        );
    }
    let fresh = "en0 tcp 192.168.127.2:50000 -> 203.0.113.9:443 ESTABLISHED:ESTABLISHED\n\
        \x20  age 00:00:00, expires in 00:02:00, 1:1 pkts, 64:64 bytes\n\
        \x20  id: 0000000000000098 creatorid: 00000001\n";
    assert_eq!(
        run_steps(
            [
                states(fresh),
                kill_if("en0", "0.0.0.0/0", ""),
                kill_if("en0", "::/0", ""),
                states(fresh),
            ],
            |run| flush_states(run),
        ),
        Ok(()),
        "age 00:00:00 must be treated as newly created under strict rules"
    );
    assert_eq!(
        run_steps(
            [
                states(fresh),
                kill_if("en0", "0.0.0.0/0", "pfctl: unexpected trailing warning\n"),
            ],
            |run| flush_states(run),
        ),
        Err(FlushError::KillFailed),
        "unexpected trailing stderr line must fail kill_succeeded"
    );
}
