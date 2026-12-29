//! The one answer to "which network, and which card, does this Mac use
//! outside the tunnel" (DESIGN §134).
//!
//! Wi-Fi and Ethernet are often up together behind one router. Every route
//! of ours says `via <router>`, and the kernel puts it on the card the
//! system prefers, whatever card we had in mind: on 2026-12-29 the session
//! stayed on Wi-Fi after the cable took over, two new direct routes landed
//! on the cable, and they never matched again. So a session holds on to a
//! network, known by its router, and the kernel names the card.

use std::ffi::{c_char, CStr, CString};
use std::sync::OnceLock;

/// One of the Mac's network services with a router of its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Service {
    pub router: String,
    pub interface: String,
}

/// Wi-Fi and Ethernet (`en`), and a Thunderbolt or USB bridge.
pub(crate) fn is_physical(interface: &str) -> bool {
    interface.strip_prefix("en").or_else(|| interface.strip_prefix("bridge"))
        .is_some_and(|unit| !unit.is_empty() && unit.bytes().all(|b| b.is_ascii_digit()))
}

/// Local virtual bridge / VM / container interfaces (DESIGN §138, F-23).
pub(crate) fn is_vm_network(interface: &str) -> bool {
    interface.strip_prefix("bridge")
        .or_else(|| interface.strip_prefix("vmenet"))
        .or_else(|| interface.strip_prefix("vmnet"))
        .is_some_and(|unit| !unit.is_empty() && unit.bytes().all(|b| b.is_ascii_digit()))
}

/// Physical LAN cards for the general allowlist: `en*` always, `bridge*` only
/// when it has its own router (Thunderbolt/USB bridge). Routerless VM bridges
/// stay out of drop-protection holds (§25.3) and are opened only while connected.
pub(crate) fn is_physical_lan(interface: &str, has_router: bool) -> bool {
    is_physical(interface) && (has_router || !is_vm_network(interface))
}

/// Before a router: not this one.
pub(crate) const LEAVE: char = '!';

/// The service in use, out of `services` in the system's own order.
///
/// - The network: `keep`'s while any card still reaches that router. Moving
///   to another one can change the address the VPN gateway knows us by, and
///   then the login has to be confirmed on the phone again. Otherwise the
///   default route's, otherwise the system's first.
/// - `!router` asks for any network but that one, if there is another: the
///   VPN gateway no longer answers through it (§135.1).
/// - The card: the only one on that network, or the one the kernel uses.
pub(crate) fn choose(
    services: &[Service],
    keep: &str,
    default: impl Fn() -> Option<String>,
    kernel: impl Fn(&str) -> Option<String>,
) -> Option<usize> {
    let usable = |index: &usize| is_physical(&services[*index].interface);
    let mut all: Vec<_> = (0..services.len()).filter(usable).collect();
    if let Some(dead) = keep.strip_prefix(LEAVE) {
        if all.iter().any(|&index| services[index].router != dead) {
            all.retain(|&index| services[index].router != dead);
        }
    }
    let preferred = all.iter().copied().find(|&index| services[index].router == keep).or_else(|| {
        let name = default()?;
        all.iter().copied().find(|&index| services[index].interface == name)
    }).or_else(|| all.first().copied())?;
    let router = &services[preferred].router;
    let mut sharing = all.iter().copied().filter(|&index| services[index].router == *router);
    if sharing.clone().count() == 1 {
        return Some(preferred);
    }
    let used = kernel(router).and_then(|name| sharing.find(|&index| services[index].interface == name));
    Some(used.unwrap_or(preferred))
}

type Provider = extern "C" fn() -> *mut c_char;
static PROVIDER: OnceLock<Provider> = OnceLock::new();

fn parse(text: &str) -> Vec<Service> {
    text.lines().filter_map(|line| line.split_once('|'))
        .map(|(router, interface)| Service { router: router.into(), interface: interface.into() }).collect()
}

/// What the system's configuration says, for the callers inside Rust. None
/// in a process without the Swift shell (tests), which reads routes instead.
pub(crate) fn services() -> Option<Vec<Service>> {
    let raw = PROVIDER.get()?();
    if raw.is_null() { return None; }
    let text = unsafe { CStr::from_ptr(raw) }.to_string_lossy().into_owned();
    unsafe { libc::free(raw.cast()) };
    Some(parse(&text))
}

pub(crate) fn current(services: &[Service], keep: &str) -> Option<usize> {
    choose(services, keep, crate::connections::default_route_interface, crate::connections::route_interface)
}

/// `provider` answers with `router|interface` lines (strdup) in the system's
/// service order.
#[no_mangle]
pub extern "C" fn ac_physical_provider(provider: Provider) {
    let _ = PROVIDER.set(provider);
}

/// The chosen line's number out of `services`, or -1.
#[no_mangle]
pub extern "C" fn ac_physical_choose(services: *const c_char, keep: *const c_char) -> i32 {
    if services.is_null() || keep.is_null() { return -1; }
    let text = |raw| unsafe { CStr::from_ptr(raw) }.to_str().unwrap_or_default();
    current(&parse(text(services)), text(keep)).map_or(-1, |index| index as i32)
}

#[no_mangle]
pub extern "C" fn ac_physical_interface(name: *const c_char) -> u32 {
    if name.is_null() { return 0; }
    u32::from(unsafe { CStr::from_ptr(name) }.to_str().is_ok_and(is_physical))
}

#[no_mangle]
pub extern "C" fn ac_physical_lan_interface(name: *const c_char, has_router: u32) -> u32 {
    if name.is_null() { return 0; }
    u32::from(unsafe { CStr::from_ptr(name) }.to_str().is_ok_and(|n| is_physical_lan(n, has_router != 0)))
}

/// The default route's card while no tunnel holds it; null otherwise.
#[no_mangle]
pub extern "C" fn ac_login_direct_interface() -> *mut c_char {
    crate::connections::default_route_interface().filter(|name| is_physical(name))
        .and_then(|name| CString::new(name).ok()).map_or(std::ptr::null_mut(), CString::into_raw)
}

#[no_mangle]
pub extern "C" fn ac_login_direct_route() -> bool {
    crate::connections::default_route_interface().is_some_and(|name| is_physical(&name))
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOME: &str = "192.0.2.1";
    const OFFICE: &str = "198.51.100.1";

    fn pick(services: &[(&str, &str)], keep: &str, default: Option<&str>, kernel: Option<&str>) -> Option<String> {
        let services: Vec<_> = services.iter().map(|(router, interface)| Service { router: (*router).into(), interface: (*interface).into() }).collect();
        choose(&services, keep, || default.map(Into::into), |_| kernel.map(Into::into)).map(|index| services[index].interface.clone())
    }

    #[test]
    fn on_a_shared_router_the_kernel_names_the_card() {
        // 2026-12-29: connected over Wi-Fi, then the cable of the same network.
        let both = [(HOME, "en11"), (HOME, "en0")];
        assert_eq!(pick(&both, HOME, Some("utun5"), Some("en11")).as_deref(), Some("en11"));
        // Until the system has moved over, nothing changes; unplugged, it goes back.
        assert_eq!(pick(&both, HOME, Some("utun5"), Some("en0")).as_deref(), Some("en0"));
        assert_eq!(pick(&both[1..], HOME, Some("utun5"), Some("en0")).as_deref(), Some("en0"));
        // An answer that is no card of this network never counts.
        for odd in [None, Some("utun5"), Some("lo0"), Some("en7")] {
            assert_eq!(pick(&both, HOME, None, odd).as_deref(), Some("en11"), "{odd:?}");
        }
    }

    #[test]
    fn a_session_keeps_its_network_while_any_card_reaches_it() {
        // A second network plugged in, first in the system's order: moving there would cost a phone approval.
        let services = [(OFFICE, "en11"), (HOME, "en0")];
        assert_eq!(pick(&services, HOME, Some("utun5"), Some("en11")).as_deref(), Some("en0"));
        // The kept router moves to another card: the network is the same one.
        assert_eq!(pick(&[(HOME, "en11")], HOME, None, None).as_deref(), Some("en11"));
        // Gone altogether: the system's choice.
        assert_eq!(pick(&services[..1], HOME, Some("utun5"), None).as_deref(), Some("en11"));
    }

    #[test]
    fn a_dead_network_is_left_only_for_another_one() {
        let services = [(HOME, "en0"), (OFFICE, "en11")];
        // The Wi-Fi is first in the system's order and its internet is gone.
        assert_eq!(pick(&services, "!192.0.2.1", Some("en0"), None).as_deref(), Some("en11"));
        // Both cards of the dead network are left together.
        let three = [(HOME, "en0"), (HOME, "en7"), (OFFICE, "en11")];
        assert_eq!(pick(&three, "!192.0.2.1", Some("en7"), Some("en7")).as_deref(), Some("en11"));
        // Nothing else to go to: it stays.
        assert_eq!(pick(&services[..1], "!192.0.2.1", Some("en0"), None).as_deref(), Some("en0"));
    }

    #[test]
    fn a_new_session_takes_the_default_route_then_the_system_order() {
        let services = [(OFFICE, "en11"), (HOME, "en0")];
        assert_eq!(pick(&services, "", Some("en0"), None).as_deref(), Some("en0"));
        assert_eq!(pick(&services, "", Some("utun5"), None).as_deref(), Some("en11"));
        assert_eq!(pick(&services, "", None, None).as_deref(), Some("en11"));
        assert_eq!(pick(&[], HOME, Some("en0"), None), None);
    }

    #[test]
    fn only_physical_cards_count() {
        for name in ["en0", "en11", "bridge0"] { assert!(is_physical(name), "{name}"); }
        for name in ["utun5", "en", "bridge", "enx1", "lo0", "awdl0", "vmenet0", ""] { assert!(!is_physical(name), "{name}"); }
        assert!(is_physical_lan("en0", false) && is_physical_lan("bridge0", true));
        assert!(!is_physical_lan("bridge100", false) && !is_physical_lan("vmenet0", false));
        assert!(is_vm_network("bridge100") && is_vm_network("vmenet0") && is_vm_network("vmnet8"));
        assert!(!is_vm_network("en0") && !is_vm_network("utun5"));
        assert_eq!(pick(&[(HOME, "utun5"), (OFFICE, "bridge0")], HOME, None, None).as_deref(), Some("bridge0"));
    }

    #[test]
    fn the_swift_boundary_takes_lines_and_answers_with_a_number() {
        let call = |services: &CStr, keep: &CStr| ac_physical_choose(services.as_ptr(), keep.as_ptr());
        assert_eq!(call(c"192.0.2.1|en0\n198.51.100.1|en11", c"198.51.100.1"), 1);
        assert_eq!(call(c"", c"192.0.2.1"), -1);
        assert_eq!(ac_physical_choose(std::ptr::null(), c"".as_ptr()), -1);
        assert_eq!((ac_physical_interface(c"en0".as_ptr()), ac_physical_interface(c"utun0".as_ptr())), (1, 0));
    }

    /// The real kernel, two cards, one router (§134.2): whichever card it
    /// puts the routes on is the one we name, so they stay where they are;
    /// and when that card goes, one move later all of them are on the other.
    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "creates two bridge cards on a disposable runner or guest"]
    fn runner_two_cards_behind_one_router() {
        use std::process::Command;
        const ROUTER: &str = "198.18.77.1";
        assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
        assert_eq!(unsafe { libc::geteuid() }, 0);
        fn ifconfig(args: &[&str]) { assert!(crate::child_io::status(Command::new("/sbin/ifconfig").args(args)).unwrap().success(), "{args:?}"); }
        struct Card(&'static str, &'static str);
        impl Card {
            fn new(name: &'static str, address: &'static str) -> Self {
                ifconfig(&[name, "create"]);
                let card = Card(name, address);
                card.address(true);
                card
            }
            fn address(&self, present: bool) {
                if present { ifconfig(&[self.0, "inet", self.1, "netmask", "255.255.255.0", "up"]); }
                else { ifconfig(&[self.0, "inet", self.1, "delete"]); }
            }
        }
        impl Drop for Card {
            fn drop(&mut self) { let _ = crate::child_io::status(Command::new("/sbin/ifconfig").args([self.0, "destroy"])); }
        }
        let mut cards = vec![Card::new("bridge71", "198.18.77.2"), Card::new("bridge72", "198.18.77.3")];
        let dir = std::env::temp_dir().join(format!("ac-two-cards-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let routes = crate::direct_routes::DirectRoutes::new(dir.join("routes"), "runner".into(), false);
        let targets: Vec<String> = (1..=40).map(|host| format!("203.0.113.{host}")).collect();
        let named = |cards: &[Card]| {
            let service = |card: &Card| Service { router: ROUTER.into(), interface: card.0.into() };
            // The system's order must not matter.
            let there: Vec<_> = cards.iter().map(service).collect();
            let back: Vec<_> = cards.iter().rev().map(service).collect();
            let name = there[current(&there, ROUTER).unwrap()].interface.clone();
            assert_eq!(back[current(&back, ROUTER).unwrap()].interface, name);
            name
        };
        let first = named(&cards);
        assert!(routes.add_via(&targets, ROUTER, Some(&first)));
        assert_eq!(routes.drift(ROUTER, &first), Some(vec![]), "the kernel's own choice needs no correction");
        let other = cards.iter().find(|card| card.0 != first).unwrap().0;
        assert_eq!(routes.drift(ROUTER, other).unwrap().len(), targets.len(), "naming the other card is what never ended");

        cards.retain(|card| card.0 != first);
        // On a Mac in use the system then gives the network to the other card.
        // Nobody manages these two: a renewed address does the same.
        cards[0].address(false);
        cards[0].address(true);
        let second = named(&cards);
        assert_eq!(second, other);
        assert_eq!(crate::connections::route_interface(ROUTER).as_deref(), Some(&*second), "the network did not move over");
        routes.repoint_via(ROUTER, Some(&second));
        let missing: Vec<_> = targets.iter().filter(|ip| !routes.contains_address(ip)).cloned().collect();
        if !missing.is_empty() { assert!(routes.add_via(&missing, ROUTER, Some(&second))); }
        assert_eq!(routes.drift(ROUTER, &second), Some(vec![]));
        assert!(targets.iter().all(|ip| crate::connections::route_interface(ip).as_deref() == Some(&*second)));
        assert!(routes.remove_all());
        let _ = std::fs::remove_dir_all(dir);
    }
}
