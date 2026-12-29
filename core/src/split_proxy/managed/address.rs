//! A proxy server that moved to another address (DESIGN §135.2).

use super::{active_vpn_tunnel_if, log_folded, resolve_host_ipv4, shared, ManagedManager};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

impl ManagedManager {
    /// Nothing opens at the address this node's server had: ask its name
    /// again, now and then, and start over with the new one (§135.2).
    pub(crate) fn address_in_doubt(&self, index: usize) {
        const EVERY: Duration = Duration::from_secs(15);
        let (host, known, rev, resolver) = {
            let mut state = self.inner.lock().unwrap();
            let Some(fp) = state.current.as_ref().and_then(|cur| cur.fingerprints.get(&index)) else { return; };
            let (host, known) = (fp.spec.host().to_owned(), fp.resolved_ip);
            if host.parse::<Ipv4Addr>().is_ok() || state.doubted.get(&index).is_some_and(|at| at.elapsed() < EVERY) { return; }
            state.doubted.insert(index, Instant::now());
            (host, known, state.desired_rev, state.resolver.clone())
        };
        let _ = std::thread::Builder::new().name("ac-proxy-address".into()).stack_size(64 * 1024).spawn(move || {
            if resolve_host_ipv4(&host, resolver.as_ref()).is_none_or(|ip| ip == known) { return; }
            let manager = shared();
            let (specs, routing, resolver, tunnel_if) = {
                let mut state = manager.inner.lock().unwrap();
                if state.desired_rev != rev || state.reconciling_rev.is_some() || !state.path_ready { return; }
                let Some(routing) = state.routing.clone() else { return; };
                let tunnel_if = state.allow_vpn_tunnel.then(|| active_vpn_tunnel_if(&state)).flatten();
                state.reconciling_rev = Some(rev);
                (state.specs.clone(), routing, state.resolver.clone(), tunnel_if)
            };
            log_folded(index, "代理服务器换了地址，按新地址重新连接");
            manager.spawn_reconcile(rev, specs, routing, resolver, tunnel_if);
        });
    }

    #[cfg(test)]
    pub(crate) fn forget_doubt_for_test(&self, index: usize) { self.inner.lock().unwrap().doubted.remove(&index); }
}
