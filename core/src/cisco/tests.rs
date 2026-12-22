use super::*;

#[test]
fn disconnect_during_login_preparation_never_starts_cli_or_retries() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!(
        "ac-cancel-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&dir).unwrap();
    let cli = dir.join("vpn");
    std::fs::write(&cli, "#!/bin/sh\ncase \"$1\" in\nstate) echo '>> state: Disconnected';;\n-s) touch \"$(dirname \"$0\")/login\";;\ndisconnect) touch \"$(dirname \"$0\")/cancel\";;\nesac\n").unwrap();
    std::fs::set_permissions(&cli, std::fs::Permissions::from_mode(0o700)).unwrap();
    let (entered, wait_entered) = mpsc::channel();
    let (release, wait_release) = mpsc::channel();
    let wait_release = Mutex::new(wait_release);
    let (done, wait_done) = mpsc::channel();
    let (kill_switch, attach) = accept_protection();
    let engine = Engine::new(
        Config {
            cli: cli.to_str().unwrap().into(),
            approval_timeout_minimum: Duration::from_secs(20),
            monitor: MONITOR,
        },
        Hooks {
            state: Box::new(|_, _| {}),
            terminal: Box::new(|_| {}),
            kill_switch,
            credentials: Box::new(|| {
                Some(Credentials {
                    entry: "VPN-A".into(),
                    group: String::new(),
                    username: "u".into(),
                    password: "p".into(),
                })
            }),
            network_available: Box::new(|| true),
            before_login: Box::new(move || {
                entered.send(()).unwrap();
                wait_release.lock().unwrap().recv().unwrap();
            }),
            owned: Box::new(|_| {}),
            log: Box::new(|_| {}),
            disconnected: Box::new(move || {
                let _ = done.send(());
            }),
        },
    );
    attach(&engine);
    engine.connect();
    wait_entered.recv_timeout(Duration::from_secs(15)).unwrap();
    engine.disconnect();
    release.send(()).unwrap();
    wait_done.recv_timeout(Duration::from_secs(15)).unwrap();
    assert!(
        !dir.join("login").exists(),
        "cancelled preparation must never submit a login"
    );
    assert!(
        dir.join("cancel").exists(),
        "Cisco daemon must receive disconnect, not just CLI termination"
    );
    assert!(!engine.is_managing());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn parsing() {
    let out = "  >> state: Connecting\n  >> notice: x\n  >> state: Connected\n";
    assert_eq!(parse_state(out).as_deref(), Some("Connected"));
    assert_eq!(parse_state("nothing"), None);
    assert_eq!(
        parse_state("\r  >> state: Unknown\n\r  >> state: Disconnected\nVPN> ").as_deref(),
        Some("Disconnected")
    );
    assert_eq!(parse_server_address("  Server Address:   198.51.100.9\n").as_deref(), Some("198.51.100.9"));
    assert_eq!(parse_server_address("  Server Address: gw.example\n"), None);
    assert_eq!(last_error("  >> error: one\n  >> error: two \n").as_deref(), Some("two"));
    assert_eq!(parse_server_address("Server Address: fe80::1\n").as_deref(), Some("fe80::1"));
    assert_eq!(parse_server_address("Server Address: 1.invalid\n"), None);
}

#[test]
fn term_ignoring_cli_has_a_bounded_shutdown() {
    for script in [
        "trap '' TERM; exec sleep 30",
        "exec 1>&- 2>&-; trap '' TERM; exec sleep 30",
    ] {
        let start = Instant::now();
        let result = run(
            "/bin/sh",
            &["-c", script],
            None,
            Duration::from_millis(300),
            &mut |_| {},
            &mut |_| {},
        );
        assert_ne!(result.status, 0);
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "TERM refusal or closed output must not wedge the engine"
        );
    }
}

#[test]
fn run_streams_lines_and_prompts() {
    let mut lines = Vec::new();
    let r = run("/bin/sh", &["-c", "printf 'a\\nUsername: '; read x; printf '\\nb\\n'; exit 3"], Some("u\n"),
                Duration::from_secs(5), &mut |_| {}, &mut |l| lines.push(l.to_string()));
    assert_eq!(r.status, 3);
    // Whether the newline after the prompt comes as its own (empty)
    // line depends on how the reads split the output: ignore it.
    lines.retain(|l| !l.is_empty());
    assert_eq!(lines, vec!["a", "Username: ", "b"]);
    let t = Instant::now();
    let r = run("/bin/sleep", &["10"], None, Duration::from_millis(300), &mut |_| {}, &mut |_| {});
    assert!(t.elapsed() < Duration::from_secs(3) && r.status != 0, "timed out and ended");
}

#[test]
fn banner_lines_with_username_never_trigger_prompt_submission() {
    assert!(!is_cli_prompt("  >> Username:Enter your account", false, "Username:"));
    assert!(!is_cli_prompt("  >> Username: ", true, "Username:"));
    assert!(!is_cli_prompt("Username:Enter your account", false, "Username:"));
    assert!(!is_cli_prompt("  >> Group: [Staff] ", true, "Group:"));
    assert!(is_cli_prompt("Group: [Staff] ", true, "Group:"));
    assert!(is_cli_prompt("Username: [default] ", true, "Username:"));
    assert!(is_cli_prompt("\rUsername: ", true, "Username:"));
}

#[test]
fn password_submission_requires_a_real_prompt() {
    assert!(!is_cli_prompt("  >> Password: ", true, "Password:"));
    assert!(!is_cli_prompt("Password:Enter your password", false, "Password:"));
    assert!(is_cli_prompt("Password: ", true, "Password:"));
    assert!(is_cli_prompt("\rPassword: ", true, "Password:"));
}
