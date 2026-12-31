//! The gateway's extra question after the password (§126), through the real
//! queue, child pipes and a scripted openconnect stand-in.
use super::*;
use std::os::unix::fs::PermissionsExt;
use std::sync::mpsc::Receiver;

/// The stand-in prints what openconnect's `--dump-http-traffic` shows for a
/// gateway that takes the password and then sends a challenge form, waits
/// for the answer on stdin like openconnect's prompt, and connects only for
/// 123456. `$root/mode` picks another gateway:
///   plain     no challenge, a refused password instead
///   bare      the same without `<config-auth>`, and without "Login failed."
///   endless   a reply to the password whose form never ends
///   together  the code in the password's own form
///   steps     two more forms after the password, one with two inputs, under
///             ids and names of their own
///   unknown   a prompt that no form explains
///   slow      the gateway takes its time to check the code
///   group     a menu of login groups, asked for before the form is read
///   half      the same menu, answered from the account; half a line stands
///             on stderr while the form is read
///   signalled the question waits; a signal ends the prompt as openconnect's
const SCRIPT: &str = r#"#!/bin/sh
root=$(dirname "$0")
mode=$(cat "$root/mode" 2>/dev/null)
read -r password
ask() {
    printf '%s' "$1" >&2
    if ! read -r answer; then
        touch "$root/eof"
        printf '\nfgets (stdin): Inappropriate ioctl for device\n' >&2
        exit 1
    fi
    printf '\n' >&2
}
form='<input type="text" name="username" label="Username:"/><input type="password" name="password" label="Password:"/>'
case "$mode" in
group|half)
    if [ "$mode" = group ]; then printf 'GROUP: [Staff|Ops]:' >&2; else printf 'Please enter your' >&2; fi
    sleep 0.2
    printf 'Got HTTP response: HTTP/1.1 200 OK\n'
    printf '< <config-auth client="vpn" type="auth-request"><auth id="main"><form>%s<select name="group_list" label="GROUP:"><option>Staff</option><option>Ops</option></select></form></auth></config-auth>\n' "$form"
    if [ "$mode" = group ]; then ask ''; exit 1; fi
    sleep 0.2
    printf ' user name.\n' >&2
    printf 'AC_HOOK connect tun=utun99 gateway=198.51.100.7\n'
    while [ ! -f "$root/finish" ]; do sleep 0.01; done
    exit 0 ;;
unknown)
    printf 'Got HTTP response: HTTP/1.1 200 OK\n'
    printf '< <config-auth client="vpn" type="auth-request"><auth id="main"><form>%s</form></auth></config-auth>\n' "$form"
    ask 'Something else:' ;;
together)
    printf 'Got HTTP response: HTTP/1.1 200 OK\n'
    printf '< <config-auth client="vpn" type="auth-request"><auth id="main"><message>Enter your credentials.</message><form>%s<input type="password" name="secondary_password" label="Token code:"/></form></auth></config-auth>\n' "$form"
    ask 'Token code:'
    printf '%s\n' "$answer" > "$root/answer"
    printf '> <config-auth client="vpn" type="auth-reply"><auth><password>%s</password><secondary_password>%s</secondary_password></auth></config-auth>\n' "$password" "$answer"
    printf 'Got HTTP response: HTTP/1.1 200 OK\n'
    if [ "$answer" != 123456 ]; then
        printf '< <config-auth client="vpn" type="auth-request"><auth id="main"><message>Try again.</message></auth></config-auth>\n'
        ask 'Password:'
        touch "$root/read-more"
        exit 1
    fi
    printf '< <config-auth client="vpn" type="complete"></config-auth>\n'
    printf 'AC_HOOK connect tun=utun99 gateway=198.51.100.7\n'
    while [ ! -f "$root/finish" ]; do sleep 0.01; done
    exit 0 ;;
esac
printf '> <config-auth client="vpn" type="auth-reply"><auth><username>staff</username><password>%s</password></auth></config-auth>\n' "$password"
printf 'Got HTTP response: HTTP/1.1 200 OK\n'
case "$mode" in
bare)
    printf '< <?xml version="1.0" encoding="UTF-8"?>\n< <auth id="main"><message>Invalid credentials.</message><form>%s</form></auth>\n' "$form"
    ask 'Password:'
    touch "$root/read-more"
    exit 1 ;;
steps)
    printf '< <config-auth client="vpn" type="auth-request">\n< <auth id="step2">\n< <form><input type="text" name="serial" label="Serial:"/><input type="password" name="pin" label="Pin:"/></form>\n< </auth></config-auth>\n'
    ask 'Serial:'; serial=$answer
    ask 'Pin:'
    printf '> <config-auth client="vpn" type="auth-reply"><auth><serial>%s</serial><pin>%s</pin></auth></config-auth>\n' "$serial" "$answer"
    printf 'Got HTTP response: HTTP/1.1 200 OK\n'
    printf '< <auth id="sms"><message>Code sent.</message><form><input type="password" name="otp"/></form></auth>\n'
    ask 'otp:'
    printf '%s %s\n' "$serial" "$answer" > "$root/answer"
    printf '> <config-auth client="vpn" type="auth-reply"><auth><otp>%s</otp></auth></config-auth>\n' "$answer"
    printf 'Got HTTP response: HTTP/1.1 200 OK\n< <config-auth client="vpn" type="complete"></config-auth>\n'
    printf 'AC_HOOK connect tun=utun99 gateway=198.51.100.7\n'
    while [ ! -f "$root/finish" ]; do sleep 0.01; done
    exit 0 ;;
endless)
    printf '< <html><body>Please sign in\n'
    ask 'Password:'
    touch "$root/read-more"
    exit 1 ;;
esac
if [ "$mode" = plain ]; then
    printf '< <?xml version="1.0" encoding="UTF-8"?>\n'
    printf '< <config-auth client="vpn" type="auth-request" aggregate-auth-version="2">\n'
    printf '< <auth id="main">\n'
    printf '< <error id="15" param1="" param2="">Login failed.</error>\n'
    printf '< <input type="password" name="password" label="Password:"></input>\n'
    printf '< </auth>\n'
    printf '< </config-auth>\n'
    printf 'Login failed.\n' >&2
    printf 'Password:' >&2
    if read -r again; then touch "$root/read-more"; fi
    printf '\nfgets (stdin): Inappropriate ioctl for device\n' >&2
    exit 1
fi
if [ "$mode" = oneline ]; then
    printf '< <?xml version="1.0" encoding="UTF-8"?><config-auth client="vpn" type="auth-request" aggregate-auth-version="2"><auth id="challenge"><message id="2" param1="Open your authenticator app -&#x3E; enter the six-digit code." param2="">%%s</message><form><input type="password" name="answer" label="Response:"></input></form></auth></config-auth>\n'
else
    printf '< <?xml version="1.0" encoding="UTF-8"?>\n'
    printf '< <config-auth client="vpn" type="auth-request" aggregate-auth-version="2">\n'
    printf '< <auth id="challenge">\n'
    printf '< <title>Login</title>\n'
    printf '< <message id="2" param1="Open your authenticator app -&#x3E; enter the six-digit code." param2="">%%s</message>\n'
    printf '< <form>\n'
    printf '< <input type="password" name="answer" label="Response:"></input>\n'
    printf '< </form>\n'
    printf '< </auth>\n'
    printf '< </config-auth>\n'
fi
printf 'Response:' >&2
if [ "$mode" = signalled ]; then
    trap "printf '\nfgets (stdin): Interrupted system call\n' >&2; exit 1" TERM HUP
    while :; do sleep 0.01; done
fi
if ! read -r answer; then
    printf '\nfgets (stdin): Inappropriate ioctl for device\n' >&2
    exit 1
fi
printf '%s\n' "$answer" > "$root/answer"
if [ "$mode" = oneline ]; then
    printf '> <config-auth client="vpn" type="auth-reply"><auth><password>%s</password></auth></config-auth>\n' "$answer"
else
    printf '> <config-auth client="vpn" type="auth-reply"><auth><answer>%s</answer></auth></config-auth>\n' "$answer"
fi
if [ "$mode" = slow ]; then sleep 0.6; fi
printf 'Got HTTP response: HTTP/1.1 200 OK\n'
if [ "$answer" = 123456 ]; then
    printf '< <config-auth client="vpn" type="complete" aggregate-auth-version="2"></config-auth>\n'
    printf 'AC_HOOK connect tun=utun99 gateway=198.51.100.7\n'
    while [ ! -f "$root/finish" ]; do sleep 0.01; done
    exit 0
fi
printf '< <config-auth client="vpn" type="auth-request" aggregate-auth-version="2">\n'
printf '< <auth id="main">\n'
printf '< <error id="15" param1="" param2="">Login failed.</error>\n'
printf '< </auth>\n'
printf '< </config-auth>\n'
printf 'Login failed.\n' >&2
printf 'Password:' >&2
if read -r again; then touch "$root/read-more"; fi
printf '\nfgets (stdin): Inappropriate ioctl for device\n' >&2
exit 1
"#;

struct Fixture {
    engine: Engine,
    dir: PathBuf,
    details: Arc<Mutex<Vec<String>>>,
    terminal: Receiver<i32>,
    stopped: Receiver<()>,
}

fn wait_until(mut condition: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !condition() {
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    true
}

impl Fixture {
    fn new(mode: &str, wait: Option<f64>) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!("ac-challenge-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
        std::fs::create_dir(&dir).unwrap();
        let cli = dir.join("openconnect");
        std::fs::write(&cli, SCRIPT).unwrap();
        std::fs::write(dir.join("mode"), mode).unwrap();
        let pfctl = dir.join("pfctl");
        std::fs::write(&pfctl, "#!/bin/sh\ncase \"$*\" in\n  -E) echo 'Token : 123' >&2 ;;\n  '-s info') echo 'Status: Enabled' ;;\n  *'-s rules') echo 'block drop out quick all' ;;\n  *'-f -') cat >/dev/null ;;\nesac\n").unwrap();
        for file in [&cli, &pfctl] {
            std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let guard = Arc::new(Guard::new(network_guard::Settings {
            support_dir: dir.clone(),
            boot: Some("test".into()),
            grace: Duration::from_secs(120),
            pfctl: Some(pfctl.to_string_lossy().into()),
        }));
        guard.owner_attached();
        let details = Arc::new(Mutex::new(Vec::new()));
        let seen = details.clone();
        let (terminal_tx, terminal) = mpsc::channel();
        let terminal_tx = Mutex::new(terminal_tx);
        let (stopped_tx, stopped) = mpsc::channel();
        let stopped_tx = Mutex::new(stopped_tx);
        let config = Config {
            no_routes: true,
            test_active: true,
            test_openconnect: Some(cli.to_string_lossy().into()),
            script_path: "/usr/bin/true".into(),
            support_dir: dir.to_string_lossy().into(),
            cookie_store_path: dir.join("cookie.json").to_string_lossy().into(),
            physical_if: "en0".into(),
            drop_protection: true,
            password: "secret-password".into(),
            server: "https://vpn.example".into(),
            approval_quiet_secs: if mode == "slow" { 0.1 } else { 30.0 },
            approval_expiry_minimum: 20.0,
            test_challenge_wait: wait,
            test_input_limit: matches!(mode, "endless" | "unknown").then_some(0.3),
            ..Config::default()
        };
        let engine = Engine::new(
            config,
            Hooks {
                state: Box::new(move |_, detail| seen.lock().unwrap().push(detail.to_owned())),
                terminal: Box::new(move |reason| { let _ = terminal_tx.lock().unwrap().send(reason); }),
                physical_network: Box::new(|_| Some(("192.168.1.1".into(), "en0".into()))),
                network_available: Box::new(|| true),
                local_dns: Box::new(|_| vec![]),
                system_roots: Box::new(|| None),
                verify_bundled_code: Box::new(|_| false),
                stopped: Box::new(move || { let _ = stopped_tx.lock().unwrap().send(()); }),
            },
            guard,
        );
        Self { engine, dir, details, terminal, stopped }
    }

    fn question(&self) -> Option<String> {
        self.engine.info().challenge
    }

    fn saw(&self, detail: &str) -> bool {
        self.details.lock().unwrap().iter().any(|d| d == detail)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::write(self.dir.join("finish"), "");
        if !self.engine.shared.core.lock().unwrap().finished {
            self.engine.stop(false, true);
            let _ = self.stopped.recv_timeout(Duration::from_secs(5));
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn the_gateways_question_waits_for_the_users_answer_and_connects() {
    let f = Fixture::new("challenge", None);
    f.engine.start();
    assert!(wait_until(|| f.question().is_some()), "the gateway's question reaches the service");
    let question = f.question().unwrap();
    assert_eq!(question, "Open your authenticator app -> enter the six-digit code.");
    assert!(f.saw(challenge::CHALLENGE_DETAIL), "the panel and the bubble hear about it");
    assert!(f.engine.shared.core.lock().unwrap().child_alive(), "openconnect waits, it does not exit on EOF");
    assert!(!f.engine.answer_challenge(" \n "), "an empty answer is refused");
    assert!(!f.engine.answer_challenge("12\n34"), "a second line is never sent");
    assert!(f.engine.answer_challenge(" 123456 "));
    assert!(!f.engine.answer_challenge("123456"), "one answer per question");
    assert!(wait_until(|| f.engine.shared.core.lock().unwrap().hook_fired), "the answer completes the login");
    assert_eq!(std::fs::read_to_string(f.dir.join("answer")).unwrap(), "123456\n");
    assert!(f.question().is_none());
    assert!(f.saw(challenge::CHALLENGE_ANSWERED));
    let core = f.engine.shared.core.lock().unwrap();
    assert!(core.tail.iter().any(|l| l.contains("<answer>***</answer>")), "the answer is masked in the log tail");
    assert!(core.tail.iter().all(|l| !l.contains("123456") && !l.contains("secret-password")));
    assert_eq!(core.attempts, 1);
    assert!(!core.challenge.open(), "no input stays open once connected");
}

#[test]
fn a_login_without_a_question_closes_stdin_and_stops_on_the_refusal() {
    // Anti-lockout (§30.9): a refused password re-prompts; the prompt must
    // read EOF at once and the engine must stop, as before §126.
    let f = Fixture::new("plain", None);
    f.engine.start();
    assert_eq!(f.terminal.recv_timeout(Duration::from_secs(5)).ok(), Some(Terminal::CredentialsRejected as i32));
    assert!(!f.dir.join("read-more").exists(), "nothing more is ever written after the password");
    assert!(f.question().is_none() && !f.saw(challenge::CHALLENGE_DETAIL), "no input box for a plain login");
    let core = f.engine.shared.core.lock().unwrap();
    assert_eq!(core.last_error.as_deref(), Some("账号或密码被拒绝，请检查凭据"));
    assert_eq!(core.attempts, 1);
}

#[test]
fn a_refused_code_stops_without_another_login() {
    let f = Fixture::new("challenge", None);
    f.engine.start();
    assert!(wait_until(|| f.question().is_some()));
    assert!(f.engine.answer_challenge("000000"));
    assert_eq!(f.terminal.recv_timeout(Duration::from_secs(5)).ok(), Some(Terminal::AuthFailure as i32));
    assert!(!f.dir.join("read-more").exists(), "the re-prompt after a refused code reads EOF");
    let core = f.engine.shared.core.lock().unwrap();
    assert_eq!(core.last_error.as_deref(), Some(LOGIN_CHALLENGE_REJECTED));
    assert_eq!(core.attempts, 1, "no automatic retry: the next code needs the user");
    assert!(core.info_challenge_cleared());
}

#[test]
fn an_unanswered_question_ends_the_login_after_the_wait() {
    let f = Fixture::new("challenge", Some(0.3));
    f.engine.start();
    assert!(wait_until(|| f.question().is_some()));
    assert_eq!(f.terminal.recv_timeout(Duration::from_secs(5)).ok(), Some(Terminal::AuthFailure as i32));
    assert!(!f.dir.join("answer").exists());
    assert!(f.question().is_none());
    assert_eq!(f.engine.shared.core.lock().unwrap().last_error.as_deref(), Some(LOGIN_CHALLENGE_TIMEOUT));
    assert!(!f.engine.answer_challenge("123456"), "too late: nothing waits any more");
}

#[test]
fn a_manual_stop_retires_a_pending_question() {
    let f = Fixture::new("challenge", None);
    f.engine.start();
    assert!(wait_until(|| f.question().is_some()));
    f.engine.stop(false, true);
    assert!(f.stopped.recv_timeout(Duration::from_secs(5)).is_ok());
    assert!(f.question().is_none());
    assert!(!f.engine.answer_challenge("123456"));
    assert!(!f.dir.join("answer").exists());
}

/// CI 52948727756: openconnect was gone before the engine took the stop, and
/// the exit was read as a refused password (§181). `keep_session` is how a
/// change of account, server or settings ends the session it replaces.
#[test]
fn a_stop_while_the_code_is_asked_for_is_never_a_refused_login() {
    for keep_session in [false, true] {
        let f = Fixture::new("signalled", None);
        f.engine.start();
        assert!(wait_until(|| f.question().is_some()));
        let before = f.details.lock().unwrap().len();
        f.engine.hold_stops_until_the_exit_is_handled();
        f.engine.stop(keep_session, true);
        assert!(f.stopped.recv_timeout(Duration::from_secs(5)).is_ok());
        assert_eq!(f.terminal.try_iter().collect::<Vec<_>>(), [Terminal::StoppedManual as i32], "one end, and it is the user's");
        assert_eq!(f.details.lock().unwrap()[before..], [String::new()], "nothing about a password or a code");
        assert!(f.stopped.try_recv().is_err(), "whoever waited for the stop hears of it once");
        let core = f.engine.shared.core.lock().unwrap();
        assert_eq!(core.last_error, None);
        assert_eq!(core.attempts, 1);
        assert!(!f.dir.join("manual-disconnect").exists());
    }
}

/// Every reply ends the wait for input: one that cannot be read must not
/// leave openconnect asking for the password for ever, with the network
/// blocked around it.
#[test]
fn a_refusal_in_any_shape_reads_eof_and_stops() {
    for (mode, expected) in [
        ("bare", Terminal::CredentialsRejected as i32),
        ("endless", Terminal::AuthFailure as i32),
    ] {
        let f = Fixture::new(mode, None);
        f.engine.start();
        assert_eq!(f.terminal.recv_timeout(Duration::from_secs(5)).ok(), Some(expected), "{mode}");
        assert!(f.dir.join("eof").exists() && !f.dir.join("read-more").exists(), "{mode}");
        assert!(!f.saw(challenge::CHALLENGE_DETAIL), "{mode}: no input box");
        let core = f.engine.shared.core.lock().unwrap();
        assert_eq!(core.last_error.as_deref(), Some(LOGIN_REJECTED_OR_EXTRA), "{mode}");
        assert_eq!(core.attempts, 1, "{mode}");
    }
}

#[test]
fn a_code_beside_the_password_is_asked_for_too() {
    let f = Fixture::new("together", None);
    f.engine.start();
    assert!(wait_until(|| f.question().is_some()), "openconnect's prompt for the code reaches the service");
    assert_eq!(f.question().unwrap(), "Enter your credentials.\nToken code");
    assert!(f.engine.answer_challenge("123456"));
    assert!(wait_until(|| f.engine.shared.core.lock().unwrap().hook_fired));
    let core = f.engine.shared.core.lock().unwrap();
    assert!(core.tail.iter().all(|l| !l.contains("123456") && !l.contains("secret-password")));
    assert_eq!(core.attempts, 1);
    assert!(!core.challenge.open());
}

#[test]
fn a_refused_code_beside_the_password_says_it_may_be_either() {
    let f = Fixture::new("together", None);
    f.engine.start();
    assert!(wait_until(|| f.question().is_some()));
    assert!(f.engine.answer_challenge("000000"));
    assert_eq!(f.terminal.recv_timeout(Duration::from_secs(5)).ok(), Some(Terminal::AuthFailure as i32));
    assert!(!f.dir.join("read-more").exists());
    let core = f.engine.shared.core.lock().unwrap();
    assert_eq!(core.last_error.as_deref(), Some(LOGIN_PASSWORD_OR_CODE_REJECTED));
    assert_eq!(core.attempts, 1);
}

#[test]
fn further_questions_are_asked_one_by_one_whatever_their_names() {
    let f = Fixture::new("steps", None);
    f.engine.start();
    for (question, answer) in [("Serial", "777001"), ("Pin", "777002"), ("Code sent.", "777003")] {
        assert!(wait_until(|| f.question().as_deref() == Some(question)), "{question}: {:?}", f.question());
        assert!(f.engine.answer_challenge(answer));
    }
    assert!(wait_until(|| f.engine.shared.core.lock().unwrap().hook_fired));
    assert_eq!(std::fs::read_to_string(f.dir.join("answer")).unwrap(), "777001 777003\n");
    let core = f.engine.shared.core.lock().unwrap();
    assert!(core.tail.iter().all(|l| !l.contains("77700")), "answers are masked in fields of any name: {:?}", core.tail);
}

#[test]
fn a_prompt_no_form_explains_still_stops_at_once() {
    let f = Fixture::new("unknown", None);
    f.engine.start();
    assert_eq!(f.terminal.recv_timeout(Duration::from_secs(5)).ok(), Some(Terminal::AuthFailure as i32));
    assert!(f.dir.join("eof").exists() && !f.saw(challenge::CHALLENGE_DETAIL));
    assert_eq!(f.engine.shared.core.lock().unwrap().last_error.as_deref(), Some(LOGIN_EXTRA_INPUT));
}

/// The prompt and its form come through different pipes. With the prompt read
/// first the login waited 30 s, then blamed an unsupported question (§181.1).
#[test]
fn a_login_group_is_asked_for_at_once_whichever_is_read_first() {
    let f = Fixture::new("group", None);
    f.engine.start();
    assert_eq!(f.terminal.recv_timeout(Duration::from_secs(5)).ok(), Some(Terminal::AuthFailure as i32));
    assert_eq!(f.engine.shared.core.lock().unwrap().last_error.as_deref(), Some(LOGIN_NEED_GROUP));
    let f = Fixture::new("half", None);
    f.engine.start();
    assert!(wait_until(|| f.engine.shared.core.lock().unwrap().hook_fired), "half a line is no question");
}

#[test]
fn a_slow_check_of_the_code_is_no_request_on_the_phone() {
    let f = Fixture::new("slow", None);
    f.engine.start();
    assert!(wait_until(|| f.question().is_some()));
    f.details.lock().unwrap().clear();
    assert!(f.engine.answer_challenge("123456"));
    assert!(wait_until(|| f.engine.shared.core.lock().unwrap().hook_fired));
    assert!(!f.saw("awaiting approval"), "{:?}", f.details.lock().unwrap());
}

#[test]
fn the_question_text_comes_from_the_form() {
    let msg = |xml: &str| challenge::tag_text(xml, "message");
    assert_eq!(
        msg(r#"<message id="2" param1="Line one.&#x0A;Line two &#x3E; next &amp; last" param2="">%s</message>"#).as_deref(),
        Some("Line one.\nLine two > next & last")
    );
    assert_eq!(msg("<message>Enter the code from your token.</message>").as_deref(), Some("Enter the code from your token."));
    assert_eq!(msg(r#"<message id="2" param1="" param2="">%s</message>"#), None, "empty: the fallback text is used");
    assert_eq!(msg("<message id=\"2\"/><title>Login</title>"), None);
    assert_eq!(msg("<messages>no</messages>"), None);
    assert_eq!(msg("<message>a &bogus; b &#9; c</message>").as_deref(), Some("a &bogus; b  c"), "unknown entities stay, controls go");
    let long = format!("<message>{}</message>", "x".repeat(2000));
    assert_eq!(msg(&long).map(|m| m.chars().count()), Some(600));
}

fn read(xml: &str, sent: bool, login: &mut Vec<challenge::Input>) -> challenge::Form {
    challenge::read_form(&format!("<config-auth>{xml}</config-auth>"), sent, login)
}

fn questions(list: &[&str]) -> challenge::Form {
    challenge::Form::Questions(list.iter().map(|text| text.to_string()).collect())
}

const USER: &str = r#"<input type="text" name="username" label="Username:"/>"#;
const PASSWORD: &str = r#"<input type="password" name="password" label="Password:"/>"#;

#[test]
fn a_gateways_own_words_survive_with_an_arrow_in_them() {
    // The shape a user of such a gateway sent (2026-12-24): a raw `>` inside
    // the attribute must not end the tag.
    let form = r#"<auth id="challenge">
<message id="2" param1="请打开手机上的验证 App -> 工作台 -> 动态口令，输入六位验证码." param2="">%s</message>
<form method="post" action="/auth"><input type="password" name="answer" label="Response:"></input></form></auth>"#;
    assert_eq!(read(form, true, &mut vec![]), questions(&["请打开手机上的验证 App -> 工作台 -> 动态口令，输入六位验证码."]));
}

#[test]
fn what_openconnect_will_ask_is_told_from_the_password_asked_again() {
    use challenge::Form::{Password, Plain};
    let form = |id: &str, inputs: &str| format!("<auth id=\"{id}\"><message>Sign in</message><form>{inputs}</form></auth>");
    let code = "<input\n type=\"password\" name=\"secondary_password\" label=\"Code &#x3E;\"/>";
    let login = |inputs: &str| { let mut login = vec![]; (read(&form("main", inputs), false, &mut login), login) };

    // Before the password is out.
    assert_eq!(login(&format!("{USER}{PASSWORD}")).0, Plain, "openconnect has both");
    assert_eq!(login(USER).0, Plain);
    assert_eq!(login(&format!("{USER}{PASSWORD}{code}")).0, questions(&["Sign in\nCode >"]));
    assert_eq!(login(&format!("{USER}{PASSWORD}<input name='realm' label='Realm：'/>{code}")).0,
        questions(&["Sign in\nRealm", "Sign in\nCode >"]));
    assert_eq!(login(&format!("{USER}{code}{PASSWORD}")).0, Password, "openconnect would put the password in the first field");

    // After it: the same input again is a refusal, under any id but "challenge".
    let (_, mut seen) = login(&format!("{USER}{PASSWORD}"));
    assert_eq!(read(&form("main", &format!("{USER}{PASSWORD}")), true, &mut seen), Password);
    assert_eq!(read(&form("retry", PASSWORD), true, &mut seen), Password);
    assert_eq!(read(&form("main", PASSWORD), true, &mut vec![]), Password, "the login form was never seen");
    assert_eq!(read(&form("main", r#"<input type="password" name="password" label="Token:"/>"#), true, &mut seen), questions(&["Sign in"]));
    assert_eq!(read(&form("challenge", PASSWORD), true, &mut seen), questions(&["Sign in"]));
    assert_eq!(read(&form("otp", r#"<input type="text" name="otp"/>"#), true, &mut seen), questions(&["Sign in"]));
    assert_eq!(read(r#"<auth id="x"><input type="text" name="otp"/></auth>"#, true, &mut seen), questions(&[challenge::CHALLENGE_FALLBACK]));
    assert_eq!(read(r#"<auth id="challenge"><error>Try again.</error><message><![CDATA[Enter a -> b & c]]></message><input name="answer"/></auth>"#, true, &mut seen),
        questions(&["Try again.\nEnter a -> b & c"]));
    // Answers would not help.
    let expired = r#"<input type="password" name="new_password"/><input type="password" name="verify_password"/>"#;
    assert_eq!(read(&form("main", expired), true, &mut seen), challenge::Form::Unsupported(LOGIN_NEW_PASSWORD));
    let browser = r#"<sso-v2-login>https://idp.example/</sso-v2-login><input type="sso" name="sso-token"/>"#;
    assert_eq!(login(browser).0, challenge::Form::Unsupported(LOGIN_SSO));
    // §20.13 / F-11: gateway rejects missing/expired client cert with error id 86
    // and only a group_list menu — must stop as a certificate failure, not a Group error.
    let cert_fail = r#"<config-auth><auth id="main"><error id="86">Certificate Validation Failure</error><form><select name="group_list"><option>Staff</option></select></form></auth></config-auth>"#;
    assert_eq!(read(cert_fail, false, &mut vec![]), challenge::Form::Unsupported(LOGIN_CLIENT_CERT_FAILED));
    // Nothing openconnect would stop for.
    assert_eq!(read(r#"<auth id="challenge"><message>Notice only.</message><input type="hidden" name="state"/><input type="submit"/></auth>"#, true, &mut seen), Plain);
    assert_eq!(read("", true, &mut seen), Plain);
}

#[test]
fn single_line_challenge_xml_also_opens_and_connects() {
    let f = Fixture::new("oneline", None);
    f.engine.start();
    assert!(wait_until(|| f.question().is_some()), "single-line challenge XML reaches the service");
    assert_eq!(f.question().unwrap(), "Open your authenticator app -> enter the six-digit code.");
    assert!(f.engine.answer_challenge("123456"));
    assert!(wait_until(|| f.engine.shared.core.lock().unwrap().hook_fired));
    let core = f.engine.shared.core.lock().unwrap();
    assert!(core.tail.iter().all(|l| !l.contains("123456") && !l.contains("secret-password")));
    assert!(!core.challenge.open());
}

#[test]
fn the_answer_is_masked_like_the_password() {
    assert_eq!(redact("> <auth><answer>123456</answer></auth>"), "> <auth><answer>***</answer></auth>");
    assert_eq!(
        redact("> <config-auth><auth><username>staff</username><password>p</password><otp>1</otp><x></x><y>secret</y></auth></config-auth>"),
        "> <config-auth><auth><username>staff</username><password>***</password><otp>***</otp><x></x><y>***</y></auth></config-auth>"
    );
    assert_eq!(redact("< <auth><message>Hi</message></auth>"), "< <auth><message>Hi</message></auth>", "the gateway's words stay");
    assert_eq!(redact("> <auth><broken>1"), "> <auth><broken>***", "no panic on half a line and unclosed auth tag stays fail-closed");
    for text in [challenge::CHALLENGE_DETAIL, LOGIN_CHALLENGE_REJECTED, LOGIN_PASSWORD_OR_CODE_REJECTED, LOGIN_CHALLENGE_TIMEOUT,
        LOGIN_CLIENT_CERT_FAILED, LOGIN_NEED_GROUP, LOGIN_SSO, LOGIN_POSTURE, LOGIN_SECOND_CERT, LOGIN_NEW_PASSWORD] {
        assert_eq!(crate::diagnostics::detail(&serde_json::json!(text)), text);
    }
}

impl Core {
    fn info_challenge_cleared(&self) -> bool {
        self.challenge.pending.is_none() && !self.challenge.open()
    }
}

#[test]
fn round2_challenge_remaining_mutants_killed() {
    use std::process::{Command, Stdio};

    // 1. decode_entities (279..282) & form_text identical error/message (213:41) & read_form multi-input after sent (198:39)
    // plus reply_end (112:33) & sent_fields (313..332).
    assert_eq!(reply_end("<auth>hi</auth>"), Some("<auth>hi</auth>".len()));
    assert_eq!(reply_end("<config-auth><auth/></config-auth>"), Some("<config-auth><auth/></config-auth>".len()));
    assert!(sent_fields("</auth><auth>").is_empty());
    assert!(sent_fields("<auth></auth>").is_empty());
    let parsed_fields = sent_fields("<auth><></x><self/><aa>11</aa><bb>22</bb></auth>");
    assert_eq!(parsed_fields.len(), 2);
    assert_eq!(parsed_fields[0].0, "aa");
    assert_eq!(&"<auth><></x><self/><aa>11</aa><bb>22</bb></auth>"[parsed_fields[0].1.clone()], "11");
    assert_eq!(parsed_fields[1].0, "bb");
    assert_eq!(&"<auth><></x><self/><aa>11</aa><bb>22</bb></auth>"[parsed_fields[1].1.clone()], "22");

    assert_eq!(decode_entities("&lt;&gt;&quot;&apos;&amp;"), "<>\"'&");
    assert_eq!(
        form_text("<auth><error>Same notice</error><message>Same notice</message></auth>").as_deref(),
        Some("Same notice")
    );
    let mut seen = vec![Input { name: "password".into(), label: "Password".into(), secret: true }];
    let two_after_sent = read_form(
        r#"<auth id="challenge"><message>Verify</message><input type="text" name="a" label="First:"/><input type="text" name="b" label="Second:"/></auth>"#,
        true,
        &mut seen,
    );
    assert_eq!(
        two_after_sent,
        Form::Questions(vec!["Verify\nFirst".into(), "Verify\nSecond".into()])
    );
    let one_after_sent = read_form(
        r#"<auth id="challenge"><message>Verify</message><input type="text" name="a" label="First:"/></auth>"#,
        true,
        &mut seen,
    );
    assert_eq!(one_after_sent, Form::Questions(vec!["Verify".into()]));

    // Helper Engine for direct Core/Shared state tests (no openconnect spawn needed).
    let dir = tempfile::tempdir().unwrap();
    let guard = Arc::new(Guard::new(network_guard::Settings {
        support_dir: dir.path().to_owned(),
        boot: Some("B1".into()),
        grace: Duration::from_secs(60),
        pfctl: None,
    }));
    let engine = Engine::new(
        Config {
            no_routes: true,
            test_active: true,
            support_dir: dir.path().to_string_lossy().into_owned(),
            boot_session: "B1".into(),
            script_path: "/usr/bin/true".into(),
            ..Config::default()
        },
        Hooks {
            state: Box::new(|_, _| {}),
            terminal: Box::new(|_| {}),
            network_available: Box::new(|| true),
            physical_network: Box::new(|_| None),
            local_dns: Box::new(|_| vec![]),
            system_roots: Box::new(|| None),
            verify_bundled_code: Box::new(|_| false),
            stopped: Box::new(|| {}),
        },
        guard,
    );

    let spawn_cat = || {
        let mut cmd = Command::new("/bin/cat");
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child = crate::child_io::spawn(&mut cmd).unwrap();
        let stdin = child.stdin.take().unwrap();
        (child, stdin)
    };

    {
        let mut c = engine.shared.core.lock().unwrap();
        // 2. input_limit (573:9) & challenge_wait_secs (581:9) defaults when test overrides are None.
        assert_eq!(c.input_limit(12.5), 12.5);
        assert_eq!(c.challenge_wait_secs(), CHALLENGE_WAIT_SECS);

        // 3. observe_auth_reply: multi-line accumulation (419:12), group_menu detection (426:38, 427:64),
        // Form::Plain closes stdin only when sent == true (449:32).
        let (mut cat1, stdin1) = spawn_cat();
        c.challenge.stdin = Some(stdin1);
        c.credential_sent_in_attempt = false;
        engine.shared.observe_auth_reply(&mut c, "< <config-auth>");
        engine.shared.observe_auth_reply(&mut c, "< <auth id=\"main\"><form><select name=\"group_list\"><option>Staff</option></select></form></auth></config-auth>");
        assert!(c.challenge.group_menu, "group_list select before sent must set group_menu");
        assert!(c.challenge.stdin.is_some(), "Form::Plain before sent must keep stdin open");

        // Non-group_list select clears group_menu.
        engine.shared.observe_auth_reply(&mut c, "< <config-auth><auth id=\"main\"><form><select name=\"realm\"><option>A</option></select></form></auth></config-auth>");
        assert!(!c.challenge.group_menu);
        assert!(c.challenge.stdin.is_some());

        // After sent == true, Form::Plain closes stdin and does not set group_menu.
        c.credential_sent_in_attempt = true;
        engine.shared.observe_auth_reply(&mut c, "< <config-auth><auth id=\"main\"><form><select name=\"group_list\"><option>Staff</option></select></form></auth></config-auth>");
        assert!(!c.challenge.group_menu);
        assert!(c.challenge.stdin.is_none(), "Form::Plain after sent must close stdin");
        let _ = cat1.wait();

        // 4. observe_prompt (462:40, 471:19) & challenge_timer (534:58).
        let (mut cat2, stdin2) = spawn_cat();
        c.challenge.stdin = Some(stdin2);
        c.challenge.pending = None;
        c.challenge.prompt_check = false;
        c.challenge.group_menu = false;
        c.err_buffer.clear();
        engine.shared.observe_prompt(&mut c);
        assert!(!c.challenge.prompt_check, "empty err_buffer must not arm prompt_check");
        c.err_buffer = "Prompt:".into();
        c.challenge.pending = Some("Already asked".into());
        engine.shared.observe_prompt(&mut c);
        assert!(!c.challenge.prompt_check, "pending question must not arm prompt_check");
        c.challenge.pending = None;
        engine.shared.observe_prompt(&mut c);
        assert!(c.challenge.prompt_check);
        let tok1 = c.tokens[Timer::Challenge as usize];
        assert_ne!(tok1, 0);
        engine.shared.observe_prompt(&mut c);
        assert_eq!(c.tokens[Timer::Challenge as usize], tok1, "second observe_prompt while prompt_check=true must not re-arm");

        // challenge_timer when prompt_check=true and err_buffer empty keeps stdin open and re-arms.
        c.err_buffer.clear();
        engine.shared.challenge_timer(&mut c);
        assert!(c.challenge.stdin.is_some());
        assert!(!c.challenge.prompt_check);
        // challenge_timer when prompt_check=true and err_buffer non-empty closes stdin.
        c.challenge.prompt_check = true;
        c.err_buffer = "Still waiting:".into();
        engine.shared.challenge_timer(&mut c);
        assert!(c.challenge.stdin.is_none());
        let _ = cat2.wait();

        // 5. carries_login_input (481..484).
        c.challenge.login = vec![Input { name: "passcode".into(), label: String::new(), secret: true }];
        c.challenge.answer_fields = vec!["username".into(), "otp".into()];
        c.challenge.answered = false;
        assert!(!Shared::carries_login_input(&c, "password=secret")); // missing "> "
        assert!(Shared::carries_login_input(&c, "> <auth><password>s</password></auth>"));
        assert!(Shared::carries_login_input(&c, "> <auth><passcode>s</passcode></auth>"));
        assert!(!Shared::carries_login_input(&c, "> <auth><otp>123</otp></auth>"), "answered=false must return false for answer_fields");
        c.challenge.answered = true;
        assert!(Shared::carries_login_input(&c, "> <auth><otp>123</otp></auth>"));
        assert!(!Shared::carries_login_input(&c, "> <auth><username>alice</username></auth>"), "username must never count as challenge answer");
        assert!(!Shared::carries_login_input(&c, "> <auth><other>1</other></auth>"));

        // 6. challenge_asked cancels ApprovalTimeout only when state == AwaitingApproval (489:27).
        c.tokens[Timer::ApprovalTimeout as usize] = 42;
        c.driver.state = SessionStatus::Connecting;
        engine.shared.challenge_asked(&mut c, "Code?".into());
        assert_eq!(c.tokens[Timer::ApprovalTimeout as usize], 42);
        c.driver.state = SessionStatus::AwaitingApproval;
        engine.shared.challenge_asked(&mut c, "Code2?".into());
        assert_eq!(c.tokens[Timer::ApprovalTimeout as usize], 0);

        // 7. answer_challenge guards in isolation (504:62).
        let (mut cat3, stdin3) = spawn_cat();
        let alive = Arc::new(AtomicBool::new(true));
        c.child = Some(Child { pid: cat3.id() as i32, generation: 1, alive: alive.clone() });
        c.challenge.stdin = Some(stdin3);
        c.challenge.pending = None;
        c.stop_requested = false;
        assert!(!engine.shared.answer_challenge(&mut c, "123456"), "no pending must fail");
        c.challenge.pending = Some("Code?".into());
        c.stop_requested = true;
        assert!(!engine.shared.answer_challenge(&mut c, "123456"), "stop_requested must fail");
        c.stop_requested = false;
        alive.store(false, Ordering::SeqCst);
        assert!(!engine.shared.answer_challenge(&mut c, "123456"), "dead child must fail");
        alive.store(true, Ordering::SeqCst);
        assert!(engine.shared.answer_challenge(&mut c, "123456"), "all preconditions met must succeed");

        // 8. sent_fields 317:89 (at + i -> at - i): leading space inside <auth> sets i=1.
        let names: Vec<&str> = challenge::sent_fields("> <auth> <otp>123</otp></auth>")
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        assert_eq!(names, vec!["otp"]);

        // 9. MAX_REPLY_BYTES 43:35 (16*1024 vs 16+1024=1040): while stdin is open, an
        // unclosed multi-line reply > 1200 bytes is kept in c.challenge.reply without truncation.
        c.challenge.reply.clear();
        let pad = "x".repeat(1400);
        let big_reply = format!("< <config-auth><message>{pad}</message>");
        assert!(big_reply.len() > 1200);
        engine.shared.observe_auth_reply(&mut c, &big_reply);
        assert!(
            c.challenge.reply.len() > 1200,
            "reply > 1040 bytes must not be truncated by MAX_REPLY_BYTES (got len={})",
            c.challenge.reply.len()
        );
        c.challenge.stdin = None;
        c.child = None;
        let _ = cat3.wait();
    }
    engine.stop(false, false);
}
