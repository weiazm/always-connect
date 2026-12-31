import Foundation

/// Proxies with Cisco off (DESIGN.md §69.20): a thin shell over the Rust
/// session (core/src/proxy_only.rs). The service decides when it runs
/// (HelperDaemon.reconcileProxyOnly, the rule is the core's); this only
/// starts, feeds and stops it, and tells it about network changes.
final class ProxyOnlySession {
    private let handleLock = NSLock()
    private var handle: OpaquePointer?
    private weak var queue: DispatchQueue?
    private var networkRetry: DispatchWorkItem?
    private var wakeMonitor: SystemWakeMonitor?

    /// The local network the session asks for every name it does not proxy:
    /// always the one the Mac itself uses. There is no login to keep here,
    /// and the names have to come from where the traffic goes (§135.1).
    private func network() -> String {
        let physical = PhysicalNetwork.current()
        if TestSeam.isActive {
            // SessionHarness runs non-root under ALWAYSCONNECT_TEST_ROOT with
            // no_routes=true; keep it isolated from the host Mac's live VPN or
            // loopback DNS so tests stay deterministic.
            let iface = physical?.interface ?? "lo0"
            let gateway = physical?.gateway ?? "192.0.2.1"
            let wire: [String: Any] = [
                "interface": iface,
                "gateway": gateway,
                "dns": ["192.0.2.53"],
                "defaultInterface": iface,
            ]
            let data = (try? JSONSerialization.data(withJSONObject: wire)) ?? Data("{}".utf8)
            return String(decoding: data, as: UTF8.self)
        }
        let interface = physical?.interface
        let dns = interface.map { LocalDNS.servers(for: $0) } ?? []
        var wire: [String: Any] = ["dns": dns]
        if let physical { wire["interface"] = physical.interface; wire["gateway"] = physical.gateway }
        let data = (try? JSONSerialization.data(withJSONObject: wire)) ?? Data("{}".utf8)
        return String(decoding: data, as: UTF8.self)
    }

    private static var probeInstalled = false

    private static func installProbeIfNeeded() {
        guard !probeInstalled else { return }
        probeInstalled = true
        ac_proxy_only_set_egress_probe_with_peer(nil) { _, request, length, peer, capacity in
            EgressProbe.exchange(request, length: length, peerBuffer: peer, capacity: capacity)
        }
    }

    /// nil and the reason when it cannot start.
    static func start(rules: String, egressJSON: String? = nil, wakeQueue: DispatchQueue? = nil) -> (ProxyOnlySession?, String?) {
        installProbeIfNeeded()
        var error: UnsafeMutablePointer<CChar>?
        let session = ProxyOnlySession()
        let handle = ac_proxy_only_start_with_egress(rules, session.network(), egressJSON,
                                                     CLIOrchestrator.defaultSupportDir.path,
                                                     BootSession.id ?? "", TestSeam.isActive, &error)
        guard let handle else { return (nil, NetworkGuard.take(error) ?? "只开代理没能启动") }
        session.handle = handle
        session.queue = wakeQueue
        if let wakeQueue, !TestSeam.isActive {
            session.wakeMonitor = SystemWakeMonitor { [weak session] in
                wakeQueue.async {
                    session?.woke()
                    session?.networkChanged()
                }
            }
        }
        return (session, nil)
    }

    func update(rules: String) { if let handle { ac_proxy_only_update_rules(handle, rules) } }
    func updateEgress(_ json: String?) {
        guard let handle else { return }
        let waitMs = ac_proxy_only_update_egress(handle, json)
        if waitMs > 0 { scheduleNetworkRetry(afterMs: waitMs) }
    }
    /// On `HelperSession.queue`: applies current network facts; when rapid
    /// same-network DHCP IP changes hit cooldown or a transient resume failure
    /// (DNS write / busy port) defers activation, schedules one cancellable
    /// retry on the same serial queue (DESIGN §157.1, no background thread).
    func networkChanged() {
        networkRetry?.cancel()
        networkRetry = nil
        guard let handle else { return }
        let waitMs = ac_proxy_only_update_network(handle, network())
        guard waitMs > 0 else { return }
        scheduleNetworkRetry(afterMs: waitMs)
    }
    private func scheduleNetworkRetry(afterMs waitMs: UInt32) {
        networkRetry?.cancel()
        networkRetry = nil
        guard let queue else { return }
        let work = DispatchWorkItem { [weak self] in
            guard let self else { return }
            self.networkRetry = nil
            self.networkChanged()
        }
        networkRetry = work
        queue.asyncAfter(deadline: .now() + .milliseconds(Int(waitMs)), execute: work)
    }
    func woke() { if let handle { ac_proxy_only_woke(handle) } }
    var statusJSON: String {
        handleLock.lock()
        defer { handleLock.unlock() }
        return handle.flatMap { NetworkGuard.take(ac_proxy_only_status($0)) } ?? "{}"
    }
    var pausedReason: String? {
        guard let data = statusJSON.data(using: .utf8),
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let reason = json["proxyOnlyPaused"] as? String, !reason.isEmpty else { return nil }
        return reason
    }
    func egressStatus() -> String {
        handleLock.lock()
        defer { handleLock.unlock() }
        return handle.flatMap { NetworkGuard.take(ac_proxy_only_egress_status($0)) } ?? "{}"
    }
    func dnsCandidateJob(_ request: String) -> OpaquePointer? {
        handle.flatMap { ac_dns_candidate_job(nil, $0, request) }
    }

    func networkCheckJob() -> OpaquePointer? {
        handle.flatMap { ac_proxy_only_network_check_job($0) }
    }

    func connectionsJob() -> OpaquePointer? {
        handle.flatMap { ac_proxy_only_connections_job($0) }
    }

    func recheckEgressFailures(_ group: UInt32) -> Bool {
        handle.map { ac_proxy_only_recheck_egress($0, group) } ?? false
    }
    func allowEgressCountry(_ country: String, group: UInt32, started: Double, evidence: String,
                            expected: EgressProtection) -> [String]? {
        guard let handle, let cfg = try? JSONEncoder().encode(expected),
              let json = NetworkGuard.take(ac_proxy_only_allow_egress_country(
                  handle, String(decoding: cfg, as: UTF8.self), group, started, country, evidence)) else { return nil }
        return try? JSONDecoder().decode([String].self, from: Data(json.utf8))
    }

    func stop(handover: Bool = false) {
        networkRetry?.cancel()
        networkRetry = nil
        wakeMonitor?.cancel()
        wakeMonitor = nil
        handleLock.lock()
        let taken = handle
        handle = nil
        handleLock.unlock()
        guard let taken else { return }
        ac_proxy_only_stop_handover(taken, handover)
    }

    deinit { stop(handover: false) }

    static func shouldRun(wanted: Bool, engineActive: Bool) -> Bool {
        ac_proxy_only_should_run(wanted, engineActive)
    }

    static func startupRetryMs(for reason: String) -> UInt32 {
        ac_proxy_only_startup_retry_ms(reason)
    }

    static func removeLeftover() { ac_proxy_only_remove_leftover() }
}

@_silgen_name("ac_proxy_only_set_egress_probe_with_peer")
private func ac_proxy_only_set_egress_probe_with_peer(
    _ ctx: UnsafeMutableRawPointer?,
    _ cb: (@convention(c) (UnsafeMutableRawPointer?, UnsafePointer<CChar>, UnsafeMutablePointer<Int>,
                           UnsafeMutablePointer<UInt8>?, Int) -> UnsafeMutablePointer<UInt8>?)?
)
@_silgen_name("ac_proxy_only_start_with_egress")
private func ac_proxy_only_start_with_egress_c32(_ rules: UnsafePointer<CChar>, _ network: UnsafePointer<CChar>, _ egress: UnsafePointer<CChar>?, _ support: UnsafePointer<CChar>, _ boot: UnsafePointer<CChar>, _ noRoutes: UInt32, _ error: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>) -> OpaquePointer?
/// Bool and 8/16-bit values cross to Rust as 32-bit integers (DESIGN.md §79.5).
private func ac_proxy_only_start_with_egress(_ rules: UnsafePointer<CChar>, _ network: UnsafePointer<CChar>, _ egress: UnsafePointer<CChar>?, _ support: UnsafePointer<CChar>, _ boot: UnsafePointer<CChar>, _ noRoutes: Bool, _ error: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>) -> OpaquePointer? { ac_proxy_only_start_with_egress_c32(rules, network, egress, support, boot, noRoutes ? 1 : 0, error) }
@_silgen_name("ac_proxy_only_update_rules")
private func ac_proxy_only_update_rules(_ handle: OpaquePointer, _ rules: UnsafePointer<CChar>)
@_silgen_name("ac_proxy_only_connections_job")
private func ac_proxy_only_connections_job(_ handle: OpaquePointer) -> OpaquePointer?
@_silgen_name("ac_proxy_only_startup_retry_ms")
private func ac_proxy_only_startup_retry_ms(_ reason: UnsafePointer<CChar>) -> UInt32
@_silgen_name("ac_proxy_only_update_egress")
private func ac_proxy_only_update_egress(_ handle: OpaquePointer, _ json: UnsafePointer<CChar>?) -> UInt32
@_silgen_name("ac_proxy_only_update_network")
private func ac_proxy_only_update_network(_ handle: OpaquePointer, _ network: UnsafePointer<CChar>) -> UInt32
@_silgen_name("ac_proxy_only_woke")
private func ac_proxy_only_woke(_ handle: OpaquePointer)
@_silgen_name("ac_proxy_only_status")
private func ac_proxy_only_status(_ handle: OpaquePointer) -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_proxy_only_egress_status")
private func ac_proxy_only_egress_status(_ handle: OpaquePointer) -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_proxy_only_recheck_egress")
private func ac_proxy_only_recheck_egress(_ handle: OpaquePointer, _ group: UInt32) -> Bool
@_silgen_name("ac_proxy_only_allow_egress_country")
private func ac_proxy_only_allow_egress_country(
    _ handle: OpaquePointer, _ cfg: UnsafePointer<CChar>, _ group: UInt32, _ started: Double,
    _ country: UnsafePointer<CChar>, _ evidence: UnsafePointer<CChar>
) -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_proxy_only_stop_handover")
private func ac_proxy_only_stop_handover_c32(_ handle: OpaquePointer, _ handover: UInt32)
/// Bool and 8/16-bit values cross to Rust as 32-bit integers (DESIGN.md §79.5).
private func ac_proxy_only_stop_handover(_ handle: OpaquePointer, _ handover: Bool) { ac_proxy_only_stop_handover_c32(handle, handover ? 1 : 0) }
@_silgen_name("ac_proxy_only_should_run")
private func ac_proxy_only_should_run_c32(_ wanted: UInt32, _ engineActive: UInt32) -> Bool
/// Bool and 8/16-bit values cross to Rust as 32-bit integers (DESIGN.md §79.5).
private func ac_proxy_only_should_run(_ wanted: Bool, _ engineActive: Bool) -> Bool { ac_proxy_only_should_run_c32(wanted ? 1 : 0, engineActive ? 1 : 0) }
@_silgen_name("ac_proxy_only_remove_leftover")
private func ac_proxy_only_remove_leftover()

@_silgen_name("ac_proxy_only_network_check_job")
private func ac_proxy_only_network_check_job(_ handle: OpaquePointer) -> OpaquePointer?
