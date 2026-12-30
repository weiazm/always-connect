use super::*;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "ac-route-owner-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    fn owner<'a>(&'a self, kernel: &'a Fake) -> RouteOwner<'a, Fake> {
        RouteOwner {
            dir: &self.0,
            boot: "current-boot",
            kernel,
        }
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

type Row = (String, String, String);

#[derive(Default)]
struct State {
    rows: BTreeMap<(String, Option<String>), Row>,
    identities: BTreeMap<String, Tunnel>,
    physical: Option<Physical>,
    commands: Vec<String>,
    removed_dns: Vec<String>,
    refuse: Option<String>,
    refuse_dns: bool,
    /// Where a next hop leads while the physical network has no address.
    astray: Option<String>,
}

struct Fake {
    state: RefCell<State>,
    ledger: PathBuf,
}

impl Fake {
    fn new(dir: &Fixture) -> Self {
        let physical = Physical::parse("en0", "192.0.2.1").unwrap();
        let start = State {
            physical: Some(physical.clone()),
            ..State::default()
        };
        let fake = Self {
            state: RefCell::new(start),
            ledger: dir.0.join(LEDGER),
        };
        fake.put(
            "default",
            None,
            &physical.router.to_string(),
            "UGScg",
            &physical.interface,
        );
        fake
    }

    fn put(&self, prefix: &str, scope: Option<&str>, via: &str, flags: &str, interface: &str) {
        self.state.borrow_mut().rows.insert(
            (prefix.into(), scope.map(str::to_owned)),
            (via.into(), flags.into(), interface.into()),
        );
    }

    fn row(&self, prefix: &str, scope: Option<&str>) -> Option<Row> {
        self.state
            .borrow()
            .rows
            .get(&(prefix.into(), scope.map(str::to_owned)))
            .cloned()
    }

    fn tunnel(&self, name: &str, index: u32, address: &str) -> Tunnel {
        let tunnel = Tunnel {
            name: name.into(),
            index,
            address: address.parse().unwrap(),
        };
        self.state
            .borrow_mut()
            .identities
            .insert(name.into(), tunnel.clone());
        tunnel
    }

    fn connect(&self, fixture: &Fixture, tunnel: Tunnel) -> io::Result<Option<Physical>> {
        fixture.owner(self).reconcile(Desired::Connect {
            tunnel,
            gateway: "203.0.113.5".parse().unwrap(),
        })
    }
}

impl Kernel for Fake {
    fn table(&self) -> Option<String> {
        let mut text = String::from("Destination Gateway Flags Netif Expire\n");
        for ((destination, _), (gateway, flags, interface)) in &self.state.borrow().rows {
            text.push_str(&format!("{destination} {gateway} {flags} {interface}\n"));
        }
        Some(text)
    }

    fn identities(&self, tunnel: &Tunnel) -> Identity {
        if self.state.borrow().identities.get(&tunnel.name) == Some(tunnel) {
            Identity::Matches
        } else {
            Identity::Gone
        }
    }

    fn interface_exists(&self, interface: &str) -> bool {
        self.state.borrow().identities.contains_key(interface)
    }

    fn physical(&self, _: &Table<'_>, _: Option<&Physical>) -> Option<Physical> {
        self.state.borrow().physical.clone()
    }

    fn route(&self, args: &[&str]) -> bool {
        let action = args[1];
        let line = args[1..].join(" ");
        assert!(fs::read_to_string(&self.ledger)
            .unwrap()
            .lines()
            .nth(1)
            .unwrap()
            .starts_with(TUNNEL_ROW));
        let mut state = self.state.borrow_mut();
        state.commands.push(line.clone());
        if state.refuse.as_ref() == Some(&line) {
            return false;
        }
        let (scope, prefix, tail) = match &args[2..] {
            ["-ifscope", scope, prefix, tail @ ..] => (Some((*scope).into()), *prefix, tail),
            ["-host", prefix, tail @ ..] | [prefix, tail @ ..] => (None, *prefix, tail),
            _ => return false,
        };
        let key = (prefix.to_owned(), scope);
        match action {
            "delete" => state.rows.remove(&key).is_some(),
            "add" | "change" => {
                if state.rows.contains_key(&key) == (action == "add") {
                    return false;
                }
                let row = match tail {
                    ["-interface", interface] => (
                        "link#7".into(),
                        if key.1.is_some() { "UScI" } else { "USc" }.into(),
                        (*interface).into(),
                    ),
                    [gateway] => (
                        (*gateway).into(),
                        "UGHS".into(),
                        state.astray.clone().unwrap_or_else(|| state.physical.as_ref().unwrap().interface.clone()),
                    ),
                    _ => return false,
                };
                state.rows.insert(key, row);
                true
            }
            _ => false,
        }
    }

    fn remove_dns(&self, tunnel: &str) -> bool {
        let mut state = self.state.borrow_mut();
        state.removed_dns.push(tunnel.into());
        !state.refuse_dns
    }
}

#[test]
fn connects_moves_and_restores_in_order_including_configd_default() {
    let fixture = Fixture::new();
    let fake = Fake::new(&fixture);
    let tunnel = fake.tunnel("utun7", 107, "198.51.100.44");
    assert_eq!(
        fake.connect(&fixture, tunnel.clone())
            .unwrap()
            .unwrap()
            .display(),
        "en0 192.0.2.1"
    );
    assert_eq!(
        fake.state.borrow().commands,
        [
            "add -host 203.0.113.5 192.0.2.1",
            "add -ifscope utun7 default -interface utun7",
            "delete default",
            "add default -interface utun7"
        ]
    );
    let path = Physical::parse("en1", "198.51.100.1").unwrap();
    fake.state.borrow_mut().physical = Some(path.clone());
    // During wake, configd can reinstate the physical default even with
    // the original tunnel still alive. The subsequent hook must repair it.
    fake.put("default", None, "198.51.100.1", "UGScg", "en1");
    let owner = fixture.owner(&fake);
    owner
        .reconcile(Desired::Follow {
            tunnel: None,
            path: Some(path),
            require_tunnel: true,
        })
        .unwrap();
    assert_eq!(fake.row("203.0.113.5", None).unwrap().0, "198.51.100.1");
    assert_eq!(fake.row("default", None).unwrap().2, "utun7");

    // configd can install this form after the hook publishes OverridePrimary.
    fake.put("default", None, "198.51.100.44", "UGScg", "utun7");
    owner.reconcile(Desired::Restore).unwrap();
    assert_eq!(fake.row("default", None).unwrap().2, "en1");
    assert!(fake.row("default", Some("utun7")).is_none());
    assert!(fake.row("203.0.113.5", None).is_none());
    assert_eq!(fake.state.borrow().removed_dns, ["utun7"]);
    assert!(!fake.ledger.exists());
    let commands = fake.state.borrow().commands.len();
    owner.reconcile(Desired::Restore).unwrap();
    assert_eq!(fake.state.borrow().commands.len(), commands);
}

#[test]
fn reconnects_after_drop_on_a_new_network_and_rejects_a_late_hook() {
    let fixture = Fixture::new();
    let fake = Fake::new(&fixture);
    let first = fake.tunnel("utun7", 107, "198.51.100.44");
    fake.connect(&fixture, first).unwrap();
    {
        let mut state = fake.state.borrow_mut();
        state.identities.clear();
        state.rows.retain(|_, row| row.2 != "utun7");
        state.physical = Physical::parse("en1", "198.51.100.1");
    }
    let next = fake.tunnel("utun8", 108, "198.51.100.45");
    fake.connect(&fixture, next).unwrap();
    assert_eq!(fake.row("default", None).unwrap().2, "utun8");
    assert_eq!(fake.row("203.0.113.5", None).unwrap().2, "en1");
    let commands = fake.state.borrow().commands.len();
    assert!(fixture
        .owner(&fake)
        .reconcile(Desired::Follow {
            tunnel: Some("utun7".into()),
            path: None,
            require_tunnel: false,
        })
        .unwrap()
        .is_none());
    assert_eq!(fake.state.borrow().commands.len(), commands);
}

/// 2026-12-23, OWN-TUN-03 in a guest: the link was back and its address came a
/// moment later. The gateway's route went into the tunnel and stayed there.
#[test]
fn a_gateway_route_that_went_into_the_tunnel_is_taken_back() {
    let fixture = Fixture::new();
    let kernel = Fake::new(&fixture);
    kernel.connect(&fixture, kernel.tunnel("utun4", 7, "198.18.0.2")).unwrap();
    let gateway = "203.0.113.5";
    let follow = || {
        fixture.owner(&kernel).reconcile(Desired::Follow {
            tunnel: None,
            path: Physical::parse("en0", "192.0.2.1"),
            require_tunnel: false,
        })
    };
    // The outage took the physical routes away.
    kernel.state.borrow_mut().rows.remove(&(gateway.into(), None));
    kernel.state.borrow_mut().astray = Some("utun4".into());
    assert!(follow().is_err());
    assert_eq!(kernel.row(gateway, None), None, "a route to the gateway was left inside the tunnel");
    kernel.state.borrow_mut().astray = None;
    assert!(follow().is_ok(), "the next look at the network puts it right");
    assert_eq!(kernel.row(gateway, None).unwrap().2, "en0");

    // One left there earlier goes as well, another program's does not.
    kernel.put(gateway, None, "192.0.2.1", "UGHS", "utun4");
    assert!(follow().is_ok());
    assert_eq!(kernel.row(gateway, None).unwrap().2, "en0");
    kernel.put(gateway, None, "198.51.100.9", "UGHS", "utun4");
    assert!(follow().is_err());
    assert_eq!(kernel.row(gateway, None).unwrap().0, "198.51.100.9");
}

#[test]
fn a_reused_tunnel_name_and_a_borrowed_gateway_are_never_removed() {
    let fixture = Fixture::new();
    let fake = Fake::new(&fixture);
    fake.put("203.0.113.5", None, "192.0.2.1", "UGHS", "en0");
    let first = fake.tunnel("utun7", 107, "198.51.100.44");
    fake.connect(&fixture, first).unwrap();
    fake.tunnel("utun7", 110, "198.51.100.55");
    fake.put("default", None, "198.51.100.55", "UGScg", "utun7");
    let before = fake.state.borrow().commands.len();
    fixture.owner(&fake).reconcile(Desired::Restore).unwrap();
    assert_eq!(fake.state.borrow().commands.len(), before);
    assert!(fake.row("203.0.113.5", None).is_some());
    assert!(fake.row("default", Some("utun7")).is_some());
    assert!(fake.state.borrow().removed_dns.is_empty());
}

#[test]
fn failed_default_install_after_delete_can_be_restored_by_a_new_owner() {
    let fixture = Fixture::new();
    let fake = Fake::new(&fixture);
    let tunnel = fake.tunnel("utun7", 107, "198.51.100.44");
    fake.state.borrow_mut().refuse = Some("add default -interface utun7".into());
    assert!(fake.connect(&fixture, tunnel).is_err());
    assert!(fake.row("default", None).is_none());
    assert!(held(&fixture.0));
    fake.state.borrow_mut().refuse = None;
    fixture.owner(&fake).reconcile(Desired::Restore).unwrap();
    assert_eq!(fake.row("default", None).unwrap().2, "en0");
    assert!(!fake.ledger.exists());
}

#[test]
fn same_boot_migrates_both_journals_and_keeps_every_direct_row() {
    let fixture = Fixture::new();
    let fake = Fake::new(&fixture);
    let owner = fixture.owner(&fake);
    let tunnel = fixture.0.join("route-state");
    let direct = fixture.0.join("direct-routes");
    fs::write(&tunnel, "AC_BOOT=current-boot\nAC_PHYS_GW=192.0.2.1\nAC_PHYS_IF=en0\nAC_VPN_GW=203.0.113.5\nAC_TUNS=\"utun7 utun8\"\n").unwrap();
    fs::write(
        &direct,
        "boot current-boot\n203.0.113.9 192.0.2.1\nretire 203.0.113.6 192.0.2.1\n",
    )
    .unwrap();
    owner.migrate().unwrap();
    let session = owner.saved().unwrap().unwrap();
    assert_eq!(session.gateway.unwrap().to_string(), "203.0.113.5");
    assert_eq!(session.dns_tunnels, ["utun7", "utun8"]);
    assert!(!tunnel.exists() && !direct.exists());
    let routes = direct_routes::DirectRoutes::new(fake.ledger.clone(), "current-boot".into(), true);
    assert!(routes.add(&["203.0.113.5".into(), "203.0.113.7".into()], "192.0.2.1"));
    assert_eq!(
        routes.addresses(),
        ["203.0.113.7"],
        "the gateway belongs to the tunnel section only"
    );
    assert!(routes.remove_all());
    assert!(
        owner.saved().unwrap().is_some(),
        "direct cleanup retains the tunnel section"
    );
}

#[test]
fn another_boot_never_replays_tunnel_or_direct_mutations() {
    let fixture = Fixture::new();
    let fake = Fake::new(&fixture);
    fs::write(
        fixture.0.join("route-state"),
        "AC_BOOT=old-boot\nAC_PHYS_GW=192.0.2.1\nAC_VPN_GW=203.0.113.5\n",
    )
    .unwrap();
    fs::write(
        fixture.0.join("direct-routes"),
        "boot old-boot\n203.0.113.9 192.0.2.1\n",
    )
    .unwrap();
    fixture.owner(&fake).reconcile(Desired::Restore).unwrap();
    assert!(fake.state.borrow().commands.is_empty());
    assert!(!fake.ledger.exists());
}

/// Exercises the real system commands on an isolated GitHub runner only.
#[cfg(target_os = "macos")]
#[test]
#[ignore = "temporarily changes the disposable runner's IPv4 default route"]
fn runner_real_route_owner() {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::process::Command;
    assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
    assert_eq!(unsafe { libc::geteuid() }, 0);

    let socket = unsafe {
        let socket = libc::socket(libc::PF_SYSTEM, libc::SOCK_DGRAM, libc::SYSPROTO_CONTROL);
        assert!(socket >= 0);
        let socket = OwnedFd::from_raw_fd(socket);
        assert_eq!(
            libc::fcntl(socket.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC),
            0
        );
        let mut info: libc::ctl_info = std::mem::zeroed();
        for (target, value) in info.ctl_name.iter_mut().zip(b"com.apple.net.utun_control") {
            *target = *value as _;
        }
        assert_eq!(
            libc::ioctl(socket.as_raw_fd(), libc::CTLIOCGINFO, &mut info),
            0
        );
        let mut addr: libc::sockaddr_ctl = std::mem::zeroed();
        addr.sc_len = std::mem::size_of_val(&addr) as u8;
        addr.sc_family = libc::AF_SYSTEM as u8;
        addr.ss_sysaddr = libc::AF_SYS_CONTROL as u16;
        addr.sc_id = info.ctl_id;
        assert_eq!(
            libc::connect(
                socket.as_raw_fd(),
                (&addr as *const libc::sockaddr_ctl).cast(),
                addr.sc_len.into()
            ),
            0
        );
        socket
    };
    let mut name = [0u8; 32];
    let mut size = name.len() as libc::socklen_t;
    assert_eq!(
        unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::SYSPROTO_CONTROL,
                libc::UTUN_OPT_IFNAME,
                name.as_mut_ptr().cast(),
                &mut size,
            )
        },
        0
    );
    let name = std::str::from_utf8(&name[..size.saturating_sub(1) as usize]).unwrap();
    let address = "198.51.100.238";
    let gateway: Ipv4Addr = "203.0.113.252".parse().unwrap();
    assert!(crate::child_io::status(Command::new("/sbin/ifconfig")
        .args([
            name,
            "inet",
            address,
            address,
            "netmask",
            "255.255.255.255",
            "mtu",
            "1300",
            "up"
        ]))
        .unwrap()
        .success());
    let tunnel = Tunnel {
        name: name.into(),
        index: interface_index(name).unwrap(),
        address: address.parse().unwrap(),
    };
    let fixture = Fixture::new();
    let owner = RouteOwner {
        dir: &fixture.0,
        boot: "ci-run",
        kernel: &System,
    };
    let initial = owner
        .table(|table| {
            table
                .default_route(None)
                .and_then(|row| row.and_then(|row| Physical::parse(row.interface, row.gateway)))
        })
        .unwrap();
    assert!(owner
        .table(|table| table.host_signature(gateway).map(|row| row.is_none()))
        .unwrap());

    struct Restore<'a>(&'a RouteOwner<'a, System>);
    impl Drop for Restore<'_> {
        fn drop(&mut self) {
            let _ = self.0.reconcile(Desired::Restore);
            let _ = self.0.recover_missing_default();
        }
    }
    let rollback = Restore(&owner);
    owner
        .reconcile(Desired::Connect {
            tunnel: tunnel.clone(),
            gateway,
        })
        .unwrap();
    assert!(owner
        .table(|table| Some(
            table
                .default_route(None)
                .flatten()
                .is_some_and(|row| tunnel_route(row, &tunnel))
                && table
                    .default_route(Some(name))
                    .flatten()
                    .is_some_and(|row| tunnel_route(row, &tunnel))
                && table
                    .host_signature(gateway)
                    .flatten()
                    .is_some_and(|row| initial.matches(row))
        ))
        .unwrap());
    owner.reconcile(Desired::Restore).unwrap();
    assert!(owner
        .table(|table| Some(
            table
                .default_route(None)
                .flatten()
                .is_some_and(|row| initial.matches(row))
                && table.default_route(Some(name)) == Some(None)
                && table.host_signature(gateway) == Some(None)
        ))
        .unwrap());
    assert!(!owner.path().exists());
    drop(rollback);
}

#[test]
fn sanitized_summary_counts_routes_and_pending_cleanup_without_addresses() {
    let dir = Fixture::new();
    assert_eq!(
        sanitized_summary(&dir.0, "boot-a"),
        LedgerSummary::default()
    );

    let session = Session {
        tunnel: Some(Tunnel {
            name: "utun7".into(),
            index: 12,
            address: "198.51.100.10".parse().unwrap(),
        }),
        physical: Some(Physical {
            interface: "en0".into(),
            router: "192.0.2.1".parse().unwrap(),
            local: None,
        }),
        gateway: Some("203.0.113.5".parse().unwrap()),
        gateway_owners: vec![],
        dns_tunnels: vec!["utun7".into(), "utun6".into()],
    };
    let ledger = format!(
        "boot boot-a\n{TUNNEL_ROW}{}\n203.0.113.10 192.0.2.1\ninstall 203.0.113.11 192.0.2.1\nretire 203.0.113.12 192.0.2.1\n",
        serde_json::to_string(&session).unwrap()
    );
    fs::write(dir.0.join(LEDGER), ledger).unwrap();
    fs::write(
        dir.0.join("proxy-routes"),
        "boot boot-a\nproxy-routes-v2\ntun 198.19.0.0/17 utun8 15\nreject 198.19.128.0/17\n",
    )
    .unwrap();
    fs::write(dir.0.join("direct-routes"), "boot boot-a\n").unwrap();

    assert_eq!(
        sanitized_summary(&dir.0, "boot-a"),
        LedgerSummary {
            ledger_present: true,
            boot_matched: true,
            tunnel_route: true,
            direct_routes: 2,
            proxy_routes: 2,
            pending_cleanup: 4, // retire row + stale dns utun6 + parked reject + legacy direct-routes
        }
    );

    let stale = sanitized_summary(&dir.0, "boot-b");
    assert!(stale.ledger_present);
    assert!(!stale.boot_matched);
    assert!(!stale.tunnel_route);
    assert_eq!(stale.direct_routes, 0);
    assert_eq!(stale.proxy_routes, 0);
    assert_eq!(stale.pending_cleanup, 3); // stale ledger + stale proxy-routes + legacy direct-routes
}

#[test]
fn configured_router_outside_a_slash32_subnet_is_accepted_while_table_and_ledger_keep_subnet_filter() {
    let table = Table::parse(
        "Destination Gateway Flags Netif Expire\n\
         default 192.0.2.1 UGScg en0\n",
    )
    .unwrap();
    // en0 has a /32 address (198.51.100.77/32), so the router 192.0.2.1 is outside (lo, hi).
    let host_ip = u32::from("198.51.100.77".parse::<Ipv4Addr>().unwrap());
    let attached = vec![("en0".to_string(), (host_ip, host_ip))];
    let configured = vec![Service {
        router: "192.0.2.1".into(),
        interface: "en0".into(),
    }];
    let chosen = choose_physical(&table, None, &attached, configured, |services, _| {
        (!services.is_empty()).then_some(0)
    });
    assert_eq!(
        chosen,
        Some(Physical {
            interface: "en0".into(),
            router: "192.0.2.1".parse().unwrap(),
            local: None,
        }),
        "configd-supplied router must not be rejected for being outside a /32 card subnet"
    );

    // Without configd, routing-table and ledger fallbacks still require the router on the card's subnet.
    let preferred = Physical {
        interface: "en0".into(),
        router: "192.0.2.1".parse().unwrap(),
        local: None,
    };
    let inferred = choose_physical(&table, Some(&preferred), &attached, vec![], |services, _| {
        (!services.is_empty()).then_some(0)
    });
    assert_eq!(
        inferred, None,
        "table and ledger fallbacks must still reject off-subnet routers"
    );
}

#[test]
fn observation_rows_and_observed_gateway_ownership_checks() {
    let dir = Fixture::new();
    assert!(observation_rows(&dir.0).is_empty());

    let owner_path = Physical::parse("en0", "192.0.2.1").unwrap();
    let session = Session {
        tunnel: Some(Tunnel {
            name: "utun7".into(),
            index: 12,
            address: "198.51.100.10".parse().unwrap(),
        }),
        physical: Some(owner_path.clone()),
        gateway: Some("203.0.113.5".parse().unwrap()),
        gateway_owners: vec![owner_path],
        dns_tunnels: vec!["utun7".into()],
    };
    let ledger = format!(
        "boot current-boot\n{TUNNEL_ROW}{}\n203.0.113.10 192.0.2.1\n",
        serde_json::to_string(&session).unwrap()
    );
    fs::write(dir.0.join(LEDGER), ledger).unwrap();

    let rows = observation_rows(&dir.0);
    assert_eq!(rows.len(), 2, "must skip boot header line");
    assert!(observed_gateway_is_owned(&rows, "203.0.113.5", "en0", "192.0.2.1"));
    assert!(!observed_gateway_is_owned(&rows, "203.0.113.6", "en0", "192.0.2.1"));
    assert!(!observed_gateway_is_owned(&rows, "203.0.113.5", "en1", "192.0.2.1"));
    assert!(!observed_gateway_is_owned(&rows, "203.0.113.5", "en0", "192.0.2.2"));
    assert!(!observed_gateway_is_owned(&rows, "bad-ip", "en0", "192.0.2.1"));
    assert!(!observed_gateway_is_owned(&rows, "203.0.113.5", "en0", "bad-via"));
    assert!(!observed_gateway_is_owned(&[], "203.0.113.5", "en0", "192.0.2.1"));
}

#[test]
fn system_remove_dns_and_route_command_stubs_verify_darwin_invocations() {
    use std::os::unix::fs::PermissionsExt;
    let dir = Fixture::new();
    let scutil_in = dir.0.join("scutil.in");
    let scutil_fail = dir.0.join("scutil.fail");
    let scutil_stub = dir.0.join("scutil");
    fs::write(
        &scutil_stub,
        format!(
            "#!/bin/sh\ncat > '{}'\nif [ -f '{}' ]; then exit 1; fi\nexit 0\n",
            scutil_in.display(),
            scutil_fail.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&scutil_stub, fs::Permissions::from_mode(0o755)).unwrap();

    let route_err = dir.0.join("route.err");
    let route_stub = dir.0.join("route");
    fs::write(
        &route_stub,
        format!(
            "#!/bin/sh\nif [ -f '{}' ]; then echo 'route: writing to routing socket: File exists' >&2; exit 0; fi\nprintf 'add host 203.0.113.5: gateway 192.0.2.1\\n'\nexit 0\n",
            route_err.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&route_stub, fs::Permissions::from_mode(0o755)).unwrap();

    let _guard = crate::child_io::TestToolGuard::install(dir.0.clone());
    assert!(System.remove_dns("utun9"));
    assert_eq!(
        fs::read_to_string(&scutil_in).unwrap(),
        "open\nremove State:/Network/Service/utun9/IPv4\nremove State:/Network/Service/utun9/DNS\nclose\n"
    );
    fs::write(&scutil_fail, "fail").unwrap();
    assert!(!System.remove_dns("utun9"));

    assert!(System.route(&["-n", "add", "-host", "203.0.113.5", "192.0.2.1"]));
    fs::write(&route_err, "err").unwrap();
    assert!(!System.route(&["-n", "add", "-host", "203.0.113.5", "192.0.2.1"]));
}

#[test]
fn high_risk_route_owner_guards_prevent_leaks_and_orphan_defaults() {
    // 1. Tunnel name & Physical parsing guards.
    assert!(is_tunnel("utun0") && is_tunnel("utun12"));
    for bad in ["", "utun", "utun1a", "en0", "tun0"] {
        assert!(!is_tunnel(bad), "{bad} is not a valid utun name");
    }
    assert!(Physical::parse("utun0", "192.0.2.1").is_none());
    for bad_gw in ["0.0.0.0", "127.0.0.1", "169.254.1.1", "224.0.0.1", "bad"] {
        assert!(Physical::parse("en0", bad_gw).is_none(), "{bad_gw} must be rejected");
    }

    // 2. Physical identity_matches checks (interface, router, local IP).
    let p_a = Physical::parse("en0", "192.0.2.1").unwrap().with_local(Some("192.0.2.10".parse().unwrap()));
    let p_b = Physical::parse("en0", "192.0.2.1").unwrap().with_local(Some("192.0.2.11".parse().unwrap()));
    let p_legacy = Physical::parse("en0", "192.0.2.1").unwrap();
    let p_other_if = Physical::parse("en1", "192.0.2.1").unwrap().with_local(Some("192.0.2.10".parse().unwrap()));
    let p_other_gw = Physical::parse("en0", "192.0.2.2").unwrap().with_local(Some("192.0.2.10".parse().unwrap()));
    assert!(p_a.identity_matches(&p_a));
    assert!(!p_a.identity_matches(&p_b));
    assert!(!p_legacy.identity_matches(&p_a), "legacy record with None local must refresh once");
    assert!(p_a.identity_matches(&p_legacy), "unknown current local does not force refresh");
    assert!(!p_a.identity_matches(&p_other_if));
    assert!(!p_a.identity_matches(&p_other_gw));

    // 3. tunnel_route flag and gateway checks.
    let tun = Tunnel { name: "utun7".into(), index: 7, address: "198.51.100.44".parse().unwrap() };
    let parse_row = |line: &str| {
        let text = format!("Destination Gateway Flags Netif Expire\n{line}\n");
        let tbl = Table::parse(&text).unwrap();
        let row = tbl.default_route(None).unwrap().unwrap();
        tunnel_route(row, &tun)
    };
    assert!(parse_row("default link#7 USc utun7"));
    assert!(parse_row("default 198.51.100.44 UGScg utun7"));
    assert!(!parse_row("default 198.51.100.99 UGScg utun7"), "mismatched gateway address must fail");
    assert!(!parse_row("default link#7 Uc utun7"), "missing S flag must fail");
    assert!(!parse_row("default link#7 UScR utun7"), "reject flag R must fail");
    assert!(!parse_row("default link#7 UScB utun7"), "blackhole flag B must fail");
    assert!(!parse_row("default link#7 UScD utun7"), "dynamic flag D must fail");

    // 4. clear_old_dns: respects keep, skips non-tunnel, skips live foreign tunnel, propagates failure.
    let dir = Fixture::new();
    let fake = Fake::new(&dir);
    let owned = fake.tunnel("utun7", 107, "198.51.100.44");
    let _foreign_live = fake.tunnel("utun8", 108, "198.51.100.45");
    let mut session = Session {
        tunnel: Some(owned),
        physical: Some(Physical::parse("en0", "192.0.2.1").unwrap()),
        gateway: Some("203.0.113.5".parse().unwrap()),
        gateway_owners: vec![],
        dns_tunnels: vec!["utun7".into(), "utun8".into(), "utun9".into(), "not-tun".into()],
    };
    let owner = dir.owner(&fake);
    owner.clear_old_dns(&mut session, Some("utun7")).unwrap();
    // utun7 kept, utun8 live foreign (skipped), utun9 dead (removed), not-tun skipped.
    assert_eq!(fake.state.borrow().removed_dns, vec!["utun9"]);
    assert_eq!(session.dns_tunnels, vec!["utun7"]);

    fake.state.borrow_mut().refuse_dns = true;
    assert!(owner.clear_old_dns(&mut session, None).is_err(), "remove_dns failure must return Err");

    // 5. install_defaults refuses non-swappable global default (another utun) and foreign ifscope default.
    let dir2 = Fixture::new();
    let fake2 = Fake::new(&dir2);
    let t2 = fake2.tunnel("utun7", 107, "198.51.100.44");
    fake2.put("default", None, "198.51.100.99", "UGScg", "utun9");
    let s2 = Session::new(t2.clone(), Physical::parse("en0", "192.0.2.1").unwrap(), "203.0.113.5".parse().unwrap(), vec![]);
    dir2.owner(&fake2).save(Some(&s2)).unwrap();
    assert!(dir2.owner(&fake2).install_defaults(&s2).is_err(), "must not overwrite foreign VPN default");

    let dir3 = Fixture::new();
    let fake3 = Fake::new(&dir3);
    let t3 = fake3.tunnel("utun7", 107, "198.51.100.44");
    fake3.put("default", Some("utun7"), "198.51.100.99", "UGScI", "utun7");
    let s3 = Session::new(t3, Physical::parse("en0", "192.0.2.1").unwrap(), "203.0.113.5".parse().unwrap(), vec![]);
    dir3.owner(&fake3).save(Some(&s3)).unwrap();
    assert!(dir3.owner(&fake3).install_defaults(&s3).is_err(), "must not clobber foreign ifscope default");

    // 6. recover_missing_default restores physical default when absent and no-ops when present.
    let dir4 = Fixture::new();
    let fake4 = Fake::new(&dir4);
    dir4.owner(&fake4).save(Some(&s2)).unwrap();
    fake4.state.borrow_mut().rows.remove(&("default".into(), None));
    dir4.owner(&fake4).recover_missing_default().unwrap();
    assert_eq!(fake4.row("default", None).unwrap().2, "en0");
    let cmds_after = fake4.state.borrow().commands.len();
    dir4.owner(&fake4).recover_missing_default().unwrap();
    assert_eq!(fake4.state.borrow().commands.len(), cmds_after, "present default must not trigger route add");

    // 7. restore_at_start with no_routes=true.
    let dir5 = Fixture::new();
    assert_eq!(restore_at_start(&dir5.0, Some("B1"), true), "none");
    fs::write(dir5.0.join(LEDGER), "boot B1\n203.0.113.9 192.0.2.1\n").unwrap();
    assert_eq!(restore_at_start(&dir5.0, None, true), "pending");
    assert_eq!(restore_at_start(&dir5.0, Some(""), true), "pending");
    assert_eq!(restore_at_start(&dir5.0, Some("B1"), true), "restored");
    assert!(!dir5.0.join(LEDGER).exists());
    fs::write(dir5.0.join(LEDGER), "boot B0\n203.0.113.9 192.0.2.1\n").unwrap();
    assert_eq!(restore_at_start(&dir5.0, Some("B1"), true), "dropped");
    assert!(!dir5.0.join(LEDGER).exists());
}

#[test]
fn round2_route_owner_check_paths_and_high_risk_mutants_killed() {
    use crate::route_health::Role;
    use std::sync::{Arc, Mutex};

    // 1. direct_gateway checks interface & router match.
    let p = Physical::parse("en0", "192.0.2.1").unwrap();
    let s = Session::new(
        Tunnel { name: "utun7".into(), index: 7, address: "198.51.100.44".parse().unwrap() },
        p.clone(),
        "203.0.113.5".parse().unwrap(),
        vec![p],
    );
    let rows = vec![
        "boot B1".into(),
        format!("{TUNNEL_ROW}{}", serde_json::to_string(&s).unwrap()),
    ];
    assert_eq!(direct_gateway(&rows, "192.0.2.1", Some("en0")).unwrap(), Some("203.0.113.5".parse().unwrap()));
    assert!(direct_gateway(&rows, "192.0.2.2", Some("en0")).is_err());
    assert!(direct_gateway(&rows, "192.0.2.1", Some("en1")).is_err());

    // 2. reconcile Connect: retires old gateway when gateway changes; rejects when live old tunnel differs.
    let dir = Fixture::new();
    let fake = Fake::new(&dir);
    let t1 = fake.tunnel("utun7", 107, "198.51.100.44");
    fake.connect(&dir, t1).unwrap();
    let t2 = fake.tunnel("utun8", 108, "198.51.100.45");
    // While utun7 is still live, connecting utun8 must fail!
    assert!(dir.owner(&fake).reconcile(Desired::Connect {
        tunnel: t2.clone(),
        gateway: "203.0.113.99".parse().unwrap(),
    }).is_err());
    // Once utun7 is gone, connecting to a DIFFERENT gateway retires old gateway 203.0.113.5.
    fake.state.borrow_mut().identities.remove("utun7");
    fake.state.borrow_mut().rows.retain(|_, row| row.2 != "utun7");
    dir.owner(&fake).reconcile(Desired::Connect {
        tunnel: t2,
        gateway: "203.0.113.99".parse().unwrap(),
    }).unwrap();
    assert!(fake.row("203.0.113.5", None).is_none(), "old gateway must be retired on gateway change");
    assert!(fake.row("203.0.113.99", None).is_some());

    // 3. follow & restore_tunnel guards.
    let dir_empty = Fixture::new();
    assert!(!follow(&dir_empty.0, "", "en0", "192.0.2.1", false));
    assert!(follow(&dir_empty.0, "B1", "en0", "192.0.2.1", false));
    assert!(!follow(&dir_empty.0, "B1", "en0", "192.0.2.1", true));
    assert!(restore_tunnel(&dir_empty.0, "B1", false));
    assert!(restore_tunnel(&dir_empty.0, "", true));
    fs::write(dir_empty.0.join("route-state"), "AC_BOOT=B1\n").unwrap();
    assert!(!restore_tunnel(&dir_empty.0, "", false));
    assert!(!follow(&dir_empty.0, "B1", "utun0", "192.0.2.1", false));
    assert_eq!(restore_at_start(&dir_empty.0, Some("B1"), true), "restored");

    // 4. legacy_session edge cases & sanitized_summary corrupt tunnel row.
    assert!(legacy_session("AC_BOOT=B1\n", "").is_none());
    let bad_idx = legacy_session("AC_BOOT=B1\nAC_SCOPED_TUN=utun5\nAC_SCOPED_INDEX=0\nAC_SCOPED_ADDR=10.0.0.2\n", "B1").unwrap();
    assert!(bad_idx.tunnel.is_none(), "AC_SCOPED_INDEX=0 must be ignored");
    let dir_bad = Fixture::new();
    fs::write(dir_bad.0.join(LEDGER), format!("boot B1\n{TUNNEL_ROW}{{not-json\n")).unwrap();
    let bad_sum = sanitized_summary(&dir_bad.0, "B1");
    assert!(bad_sum.ledger_present && !bad_sum.boot_matched && bad_sum.pending_cleanup == 1);

    // 5. check_paths: exercises Fix::Change(default & host), Fix::Refresh(delete+add fallback), Fix::Delete, Fix::Ours, and exact PathCheckOutcome counts.
    let dir_cp = Fixture::new();
    let direct = direct_routes::DirectRoutes::new(dir_cp.0.join("direct-routes"), "B1".into(), false);
    let cmds = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
    let fixed_dns = Arc::new(Mutex::new(false));
    let fixed_def = Arc::new(Mutex::new(false));
    let fixed_direct = Arc::new(Mutex::new(false));
    let fixed_proxy = Arc::new(Mutex::new(false));

    direct.test_local_ip_hook(Box::new(|_| Some("198.51.100.10".parse().unwrap())));
    let fd_h = fixed_dns.clone();
    direct.test_ifa_health_hook(Box::new(move |ip, _, _| {
        if ip == Ipv4Addr::new(192, 0, 2, 53) && !*fd_h.lock().unwrap() {
            local_addr::RouteIfaHealth::StaleIfa { observed: Ipv4Addr::new(198, 51, 100, 2) }
        } else {
            local_addr::RouteIfaHealth::Healthy
        }
    }));
    let cmds_w = cmds.clone();
    let fd_w = fixed_dns.clone();
    let fdef_w = fixed_def.clone();
    let fdir_w = fixed_direct.clone();
    let fpx_w = fixed_proxy.clone();
    let fdef_r = fixed_def.clone();
    let fdir_r = fixed_direct.clone();
    let fpx_r = fixed_proxy.clone();
    direct.test_route_table(
        Box::new(move |args| {
            cmds_w.lock().unwrap().push(args.iter().map(|s| (*s).to_owned()).collect());
            match args {
                ["-n", "change", "default", "198.51.100.1"] => { *fdef_w.lock().unwrap() = true; 0 }
                // Refresh fallback: `change` keeps stale IFA, `add` after `delete` fixes it!
                ["-n", "add", "-host", "192.0.2.53", ..] => { *fd_w.lock().unwrap() = true; 0 }
                ["-n", "change", "-host", "203.0.113.77", "198.51.100.1", ..] => { *fdir_w.lock().unwrap() = true; 0 }
                ["-n", "change", "-host", "203.0.113.88", "198.51.100.1", ..]
                | ["-n", "delete", "-host", "203.0.113.88"] => { *fpx_w.lock().unwrap() = true; 0 }
                _ => 0,
            }
        }),
        Box::new(move || {
            let def_gw = if *fdef_r.lock().unwrap() { "198.51.100.1" } else { "192.0.2.1" };
            let dir_gw = if *fdir_r.lock().unwrap() { "198.51.100.1" } else { "192.0.2.1" };
            let px_gw = if *fpx_r.lock().unwrap() { "198.51.100.1" } else { "192.0.2.1" };
            let text = format!(
                "Destination Gateway Flags Netif Expire\n\
                 default {def_gw} UGScg en0\n\
                 192.0.2.53 198.51.100.1 UGHS en0\n\
                 203.0.113.77 {dir_gw} UGHS en0\n\
                 203.0.113.88 {px_gw} UGHS en0\n"
            );
            crate::network_check::Output { ok: true, text }
        }),
    );
    direct.test_attached_networks(vec![(0xC633_6400, 0xC633_64FF)]); // 198.51.100.0/24
    // Track 203.0.113.77 as ours so check_paths produces Fix::Ours for it!
    assert!(direct.add(&["203.0.113.77".into()], "192.0.2.1"));
    cmds.lock().unwrap().clear();

    let out = check_paths(
        &direct,
        &dir_cp.0,
        "B1",
        &[
            (Role::Gateway, Ipv4Addr::new(192, 0, 2, 53)),
            (Role::Proxy, Ipv4Addr::new(203, 0, 113, 88)),
        ],
        Some("198.51.100.1"),
        "en0",
        "换网",
        true,
    );
    assert!(out.healthy, "all fixes succeeded: {out:?}");
    assert!(out.repaired >= 3, "expected default + dns refresh + direct/proxy repairs, got {out:?}");
    assert_eq!(out.failed, 0);
    let recorded = cmds.lock().unwrap();
    assert!(recorded.iter().any(|c| c.starts_with(&["-n".into(), "change".into(), "default".into(), "198.51.100.1".into()])), "must repair default route: {recorded:?}");
    assert!(recorded.iter().any(|c| c.starts_with(&["-n".into(), "delete".into(), "-host".into(), "192.0.2.53".into()])),
        "stale refresh must fall back to delete+add: {recorded:?}");
    assert!(recorded.iter().any(|c| c.starts_with(&["-n".into(), "add".into(), "-host".into(), "192.0.2.53".into()])),
        "stale refresh fallback must re-add: {recorded:?}");
}

#[test]
fn round2_check_paths_direct_moves_and_failure_accounting_mutants_killed() {
    use crate::direct_routes::DirectRoutes;
    use crate::network_check::Output;
    use crate::route_health::Role;

    // 1. direct_moves > 0 with unreadable table during repoint_via accounts failed += direct_moves and healthy=false.
    let dir = tempfile::tempdir().unwrap();
    let direct = DirectRoutes::new(dir.path().join(LEDGER), "B1".into(), false);
    let added = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let reads_after_arm = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let armed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let added_r = std::sync::Arc::clone(&added);
    let added_w = std::sync::Arc::clone(&added);
    let reads_r = std::sync::Arc::clone(&reads_after_arm);
    let armed_r = std::sync::Arc::clone(&armed);
    direct.test_attached_networks(vec![(
        u32::from(Ipv4Addr::new(198, 51, 100, 0)),
        u32::from(Ipv4Addr::new(198, 51, 100, 255)),
    )]);
    direct.test_route_table(
        Box::new(move |args| {
            if args.contains(&"add") {
                added_w.store(true, std::sync::atomic::Ordering::SeqCst);
            }
            0
        }),
        Box::new(move || {
            if armed_r.load(std::sync::atomic::Ordering::SeqCst) {
                let n = reads_r.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if n >= 1 {
                    return Output { ok: false, text: String::new() };
                }
            }
            Output {
                ok: true,
                text: if added_r.load(std::sync::atomic::Ordering::SeqCst) {
                    "Destination Gateway Flags Netif Expire\ndefault 198.51.100.1 UGScg en0\n203.0.113.77 192.0.2.1 UGHS en0\n".into()
                } else {
                    "Destination Gateway Flags Netif Expire\ndefault 198.51.100.1 UGScg en0\n".into()
                },
            }
        }),
    );
    assert!(direct.add_via(&["203.0.113.77".into()], "192.0.2.1", Some("en0")));
    armed.store(true, std::sync::atomic::Ordering::SeqCst);
    let out_fail = check_paths(
        &direct,
        dir.path(),
        "B1",
        &[(Role::Proxy, Ipv4Addr::new(203, 0, 113, 77))],
        Some("198.51.100.1"),
        "en0",
        "换网",
        false,
    );
    assert!(!out_fail.healthy, "failing repoint_via must stay unhealthy: {out_fail:?}");
    assert_eq!(out_fail.repaired, 0);
    assert_eq!(out_fail.failed, 1);

    // 2. Fix::Delete failure increments failed += 1 and keeps healthy=false.
    let dir2 = tempfile::tempdir().unwrap();
    let direct2 = DirectRoutes::new(dir2.path().join(LEDGER), "B1".into(), false);
    direct2.test_attached_networks(vec![(
        u32::from(Ipv4Addr::new(198, 51, 100, 0)),
        u32::from(Ipv4Addr::new(198, 51, 100, 255)),
    )]);
    direct2.test_commands(
        Box::new(|_| 1),
        Output {
            ok: true,
            text: "Destination Gateway Flags Netif Expire\ndefault 198.51.100.1 UGScg en0\n192.0.2.53 192.0.2.1 UGHS en0\n".into(),
        },
    );
    let out_del_fail = check_paths(
        &direct2,
        dir2.path(),
        "B1",
        &[(Role::Dns, Ipv4Addr::new(192, 0, 2, 53))],
        Some("198.51.100.1"),
        "en0",
        "换网",
        false,
    );
    assert!(!out_del_fail.healthy);
    assert_eq!(out_del_fail.repaired, 0);
    assert_eq!(out_del_fail.failed, 1);
}
