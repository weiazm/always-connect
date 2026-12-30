//! Regression tests for keeping the saved session on transient HTTP errors
//! (503/502/504/429/500/unknown) while still invalidating on explicit 401/403
//! and respecting Retry-After + bounded fallback caps (DESIGN §151, DROP-22).

use super::*;
use std::os::unix::fs::PermissionsExt;
use std::sync::mpsc::Receiver;

struct ProbeHarness {
    engine: Engine,
    guard: Arc<Guard>,
    dir: PathBuf,
    details: Arc<Mutex<Vec<(i32, String)>>>,
    stopped: Receiver<()>,
}

const WAIT: Duration = Duration::from_secs(15);

fn wait_for(timeout: Duration, mut cond: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while !cond() {
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    true
}

impl ProbeHarness {
    fn new(tag: &str, script: &str, tune: impl FnOnce(&mut Config)) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "ac-t503-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cli = dir.join("openconnect");
        std::fs::write(&cli, script).unwrap();
        let pfctl = dir.join("pfctl");
        std::fs::write(
            &pfctl,
            "#!/bin/sh\n\
             D=$(dirname \"$0\")\n\
             echo \"$*\" >> \"$D/pfctl.log\"\n\
             case \"$*\" in\n\
               -E) echo 'Token : 1001' >&2 ;;\n\
               '-s info') echo 'Status: Enabled' ;;\n\
               '-s rules') echo 'anchor \"com.apple/300.AlwaysConnect\" all' ;;\n\
               '-s Interfaces -v') echo 'en0' ;;\n\
               '-a com.apple -s Anchors') echo '  com.apple/300.AlwaysConnect' ;;\n\
               *'-s rules') cat \"$D/current.rules\" 2>/dev/null || echo 'block drop out quick all' ;;\n\
               *'-F rules') : > \"$D/current.rules\" ;;\n\
               *'-f -') cat > \"$D/current.rules\" ;;\n\
             esac\n",
        )
        .unwrap();
        for f in [&cli, &pfctl] {
            std::fs::set_permissions(f, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let guard = Arc::new(Guard::new(network_guard::Settings {
            support_dir: dir.clone(),
            boot: Some("test-boot".into()),
            grace: Duration::from_secs(120),
            pfctl: Some(pfctl.to_string_lossy().into_owned()),
        }));
        guard.owner_attached();
        let details = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&details);
        let (stopped_tx, stopped) = mpsc::channel();
        let mut config = Config {
            no_routes: true,
            test_active: true,
            test_openconnect: Some(cli.to_string_lossy().into_owned()),
            script_path: "/usr/bin/true".into(),
            support_dir: dir.to_string_lossy().into_owned(),
            cookie_store_path: dir.join("session.json").to_string_lossy().into_owned(),
            physical_if: "en0".into(),
            login_port: Some(443),
            login_gateways: vec!["198.51.100.7".into()],
            allow_networks: vec!["192.168.1.0/24".into()],
            drop_protection: true,
            password: "secret-password".into(),
            username: "staff".into(),
            server: "https://vpn.example".into(),
            boot_session: "test-boot".into(),
            ..Config::default()
        };
        tune(&mut config);
        let engine = Engine::new(
            config,
            Hooks {
                state: Box::new(move |code, detail| {
                    seen.lock().unwrap().push((code, detail.to_owned()));
                }),
                terminal: Box::new(|_| {}),
                network_available: Box::new(|| true),
                physical_network: Box::new(|_| Some(("192.168.1.1".into(), "en0".into()))),
                local_dns: Box::new(|_| vec!["192.168.1.1".into()]),
                system_roots: Box::new(|| None),
                verify_bundled_code: Box::new(|_| true),
                stopped: Box::new(move || {
                    let _ = stopped_tx.send(());
                }),
            },
            Arc::clone(&guard),
        );
        Self { engine, guard, dir, details, stopped }
    }

    fn seed_session(&self, cookie: &str) {
        let json = format!(
            r#"{{"cookie":"{cookie}","gateway":"https://vpn.example","serverFingerprint":"","savedAtUnix":1}}"#
        );
        std::fs::write(self.dir.join("session.json"), json).unwrap();
    }

    fn starts(&self) -> Vec<String> {
        std::fs::read_to_string(self.dir.join("starts.log"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    fn pf_flushes(&self) -> usize {
        std::fs::read_to_string(self.dir.join("pfctl.log"))
            .unwrap_or_default()
            .lines()
            .filter(|l| l.contains("-F rules"))
            .count()
    }

    fn saw_detail(&self, text: &str) -> bool {
        self.details.lock().unwrap().iter().any(|(_, d)| d == text)
    }

    fn stop_and_cleanup(self) {
        self.engine.stop(false, true);
        let _ = self.stopped.recv_timeout(Duration::from_secs(5));
        drop(self.engine);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Baseline reproduction (MUST fail before fix): three transient 503 responses
/// ("VPN service unavailable; reason: <unknown>", what real openconnect 9.21
/// prints on HTTP 503) followed by recovery MUST keep the saved session with
/// ZERO password logins and show "VPN 服务器暂时不可用，正在重试".
#[test]
fn transient_503_recovers_without_password_relogin() {
    let script = r#"#!/bin/sh
D=$(dirname "$0")
read -r cred
case " $* " in *" --cookie-on-stdin "*) fed=cookie ;; *) fed=password ;; esac
echo "$fed $cred" >> "$D/starts.log"
n=$(wc -l < "$D/starts.log" | tr -d ' ')
if [ "$n" -le 3 ]; then
    echo 'VPN service unavailable; reason: <unknown>' >&2
    echo 'Creating SSL connection failed' >&2
    exit 1
fi
echo 'Got CONNECT response: HTTP/1.1 200 CONNECTED'
echo 'AC_HOOK connect tun=utun99 gateway=198.51.100.7'
while :; do sleep 0.05; done
"#;
    let h = ProbeHarness::new("503-recover", script, |_| {});
    h.seed_session("SESSION1");
    h.engine.start();
    assert!(
        wait_for(WAIT, || h.details.lock().unwrap().iter().any(|(c, _)| *c == 4)),
        "expected recovery after 3 transient 503s; starts={:?} details={:?}",
        h.starts(),
        h.details.lock().unwrap()
    );
    let starts = h.starts();
    let password_logins = starts.iter().filter(|s| s.starts_with("password ")).count();
    assert_eq!(password_logins, 0, "transient 503 must NOT trigger password login: {starts:?}");
    assert_eq!(
        starts,
        vec!["cookie SESSION1", "cookie SESSION1", "cookie SESSION1", "cookie SESSION1"]
    );
    assert!(
        h.saw_detail("VPN 服务器暂时不可用，正在重试"),
        "expected transient server-unavailable UI message; details={:?}",
        h.details.lock().unwrap()
    );
    assert_eq!(h.pf_flushes(), 0, "drop protection must never flush during 503 recovery");
    h.stop_and_cleanup();
}
