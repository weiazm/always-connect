//! A single on-demand lookup for the DNS picker. The job holds the route
//! snapshot, never an engine lock, and does not update the live policy.
use super::*;
use crate::network_check::dns_test_query;
use crate::rule_dns::{HttpsPool, TUNNEL_DOH_BUDGET};
use crate::split_proxy::Routing;
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
pub(crate) struct Request {
    address: String,
    doh: bool,
    proxy: Option<String>,
}

#[derive(Serialize)]
struct Sample {
    epoch: u64,
    status: &'static str,
    millis: Option<u64>,
}

impl Sample {
    fn waiting() -> Self {
        Self {
            epoch: 0,
            status: "waiting",
            millis: None,
        }
    }

    fn measured(
        epoch: u64,
        started: Instant,
        answer: Result<Vec<u8>, QueryError>,
        query: &[u8],
    ) -> Self {
        let status = match answer {
            Ok(packet)
                if !is_truncated(&packet)
                    && crate::on_demand::dns_addresses(&packet, query)
                        .is_some_and(|a| !a.is_empty()) =>
            {
                "ok"
            }
            Ok(_) | Err(QueryError::InvalidReply) => "invalid",
            Err(QueryError::Timeout) => "timeout",
            Err(QueryError::Certificate) => "certificate",
            Err(QueryError::ConnectionRefused) => "refused",
            Err(QueryError::ServerFailure) => "failed",
        };
        Self {
            epoch,
            status,
            millis: (status == "ok").then(|| started.elapsed().as_millis() as u64),
        }
    }
}

pub struct CandidateJob(Box<dyn FnOnce() -> Sample + Send>);
impl CandidateJob {
    pub(crate) fn run(self) -> String {
        serde_json::to_string(&(self.0)()).unwrap_or_default()
    }

    #[cold]
    pub(crate) fn prepare(inner: Arc<Inner>, own: bool, request: Request) -> Option<Self> {
        let endpoint = Endpoint::parse(&request.address, request.doh)?;
        let settings = inner.settings.read().unwrap();
        if !settings.enabled {
            return None;
        }
        let epoch = settings.epoch;
        let upstreams = settings.upstreams.clone();
        let rules = settings.rules.clone();
        let physical = settings.physical_binding.clone();
        let tunnel = settings.tunnel_binding.clone();
        drop(settings);
        let proxy = match request.proxy {
            Some(key) => {
                let route = inner.proxy.read().unwrap().clone()?;
                let server = route.dns_candidate_server(&key)?;
                Some((route, server, key))
            }
            None if own && tunnel.is_some() && upstreams.tunnel_if != upstreams.physical_if => None,
            None => return None,
        };
        Some(Self(Box::new(move || {
            static IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);
            let Some(_slot) = PathSlot::claim(&IN_FLIGHT, 8) else {
                return Sample::waiting();
            };
            let Some(query) = dns_test_query() else {
                return Sample::waiting();
            };
            if !inner.current(epoch, None) {
                return Sample::waiting();
            }
            let started = Instant::now();
            let deadline = started + TUNNEL_DOH_BUDGET;
            let answer = if let Some((route, server, key)) = &proxy {
                if route.dns_candidate_server(key).as_ref() != Some(server) {
                    return Sample::waiting();
                }
                Routing::query_dns_server(server.clone(), &endpoint, &query, deadline, |host| {
                    resolve_probe_host(
                        host,
                        &upstreams,
                        &rules,
                        &physical,
                        &tunnel,
                        inner.upstream_port,
                        deadline,
                        route,
                    )
                })
            } else {
                // Port 53 on the tunnel is confined to configured upstreams. A
                // candidate excluded by that policy has no latency sample yet.
                if let Endpoint::Plain(ip) = &endpoint {
                    let excluded = crate::network_guard::shared().is_some_and(|guard| {
                        upstreams
                            .tunnel_if
                            .as_deref()
                            .is_some_and(|iface| guard.excludes_tunnel_dns_snapshot(iface, *ip))
                    });
                    if excluded {
                        return Sample {
                            epoch,
                            status: "applyFirst",
                            millis: None,
                        };
                    }
                }
                let pool = HttpsPool::default();
                pool.reset(epoch);
                tunnel_dns_query(
                    &endpoint,
                    &query,
                    tunnel.as_ref().unwrap(),
                    &upstreams.tunnel,
                    inner.upstream_port,
                    deadline,
                    &pool,
                    epoch,
                )
            };
            if !inner.current(epoch, None) {
                return Sample::waiting();
            }
            if let Some((route, server, key)) = &proxy {
                if route.dns_candidate_server(key).as_ref() != Some(server) {
                    return Sample::waiting();
                }
            }
            Sample::measured(epoch, started, answer, &query)
        })))
    }
}

/// The same DNS bootstrap as the network check. Never ask the system resolver
/// for a proxy hostname from inside the forwarder.
pub(super) fn resolve_probe_host(
    host: &str,
    upstreams: &Upstreams,
    rules: &SplitRules,
    physical: &Option<InterfaceBinding>,
    tunnel: &Option<InterfaceBinding>,
    port: u16,
    deadline: Instant,
    route: &Routing,
) -> Option<String> {
    let local = rules.is_direct_server(host)
        || (rules.direct_name(host).is_some()
            && !rules.protects_name(host)
            && !rules.has_ip_exceptions());
    let (servers, binding) = if local {
        (&upstreams.local, physical.as_ref()?)
    } else {
        (&upstreams.tunnel, tunnel.as_ref()?)
    };
    let bootstrap = address_query(host)?;
    let reply = check_bound_dns(&bootstrap, servers, binding, port, deadline)?;
    let table = route.table();
    answer_addresses(&reply, &bootstrap)?
        .into_iter()
        .find(|ip| {
            crate::direct_routes::ordinary_unicast(*ip)
                && !crate::split_proxy::is_fake(*ip)
                && table.route_ip(*ip).is_none()
        })
        .map(|ip| ip.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn malformed_and_empty_answers_never_count_as_success() {
        let query = dns_test_query().unwrap();
        for packet in [Vec::new(), empty_answer(&query).unwrap()] {
            assert_eq!(
                Sample::measured(1, Instant::now(), Ok(packet), &query).status,
                "invalid"
            );
        }
    }
}
