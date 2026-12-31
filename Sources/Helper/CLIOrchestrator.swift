import Foundation

/// The openconnect engine, service side (DESIGN.md §15/§16, §23, §25–§30).
///
/// The engine itself — spawning openconnect, feeding the credential,
/// reading and redacting its output, cookie capture and reuse, the
/// approval wait, classifying the child's exit, retries through the
/// session driver, pf through the network gate, the split's forwarder
/// and routes, following the physical network, the manual stop — is
/// Rust (core/src/oc_engine.rs, §32.13: resident logic in Rust). This
/// class is its shell, with the interface the service always used, plus
/// what needs macOS frameworks: configd (the physical router, the local
/// DNS servers) and the system root certificates.
final class CLIOrchestrator {
    struct Config {
        var server: String
        var group: String
        var username: String
        var password: String
        var openconnectPath: String?
        var cafile: String? = nil
        var scriptPath: String
        var cookieStore: CookieStore
        /// The interface pf blocks; the connect hook's phys= replaces it.
        var physicalIf: String
        var allowNetworks: [String]
        var maxAttempts: Int?
        /// Load the connected set while the tunnel is up (§17.5); off.
        var allowDirectEgressWhenConnected = false
        var noRoutes: Bool
        /// Nil = the default Application Support dir.
        var supportDir: URL?
        /// Test tool only: each redacted child line to stderr.
        var debugChildOutput = false
        /// Own connection (§二十三): through the App's certificate relay.
        var relay: RelaySettings? = nil
        /// The domain split's list (§26.5). Nil = no forwarder.
        var directDomainsText: String? = nil
        /// 断线保护 (§26.19). Default on.
        var dropProtection = true
        var loginTarget: GatewayAddress?
        var loginGateways: [String] = []
        var egress: EgressProtection?
    }

    enum FedCredential { case password, cookie }
    enum TerminalReason { case stoppedManual, authFailure, attemptsExhausted, componentMissing, approvalDeclined, serverDisconnected, credentialsRejected }

    /// The Rust engine's Terminal codes (core/src/oc_engine.rs).
    static func terminalReason(_ code: Int32) -> TerminalReason {
        switch code {
        case 0: return .stoppedManual
        case 1: return .authFailure
        case 3: return .componentMissing
        case 4: return .approvalDeclined
        case 5: return .serverDisconnected
        case 6: return .credentialsRejected
        default: return .attemptsExhausted
        }
    }

    var onState: ((SessionDriverClient.State, String) -> Void)? {
        get { box.onState }
        set { box.onState = newValue }
    }
    var onTerminal: ((TerminalReason) -> Void)? {
        get { box.onTerminal }
        set { box.onTerminal = newValue }
    }

    static var approvalQuietSeconds: TimeInterval = TestKnobs.value("ALWAYSCONNECT_TEST_APPROVAL_QUIET") ?? 3
    /// A "Login failed" this soon after the password is a rejection,
    /// never an expired approval (§21.19).
    static var approvalExpiryMinimum: TimeInterval = TestKnobs.value("ALWAYSCONNECT_TEST_APPROVAL_MIN") ?? 20
    /// Real time (including sleep) before an unanswered password expires (DESIGN §136.1).
    static var approvalUnansweredSeconds: TimeInterval? = TestKnobs.value("ALWAYSCONNECT_TEST_APPROVAL_UNANSWERED")
    /// Limit between CSTP tunnel negotiation and AC_HOOK connect (DESIGN §136.2).
    static var connectHookTimeoutSeconds: TimeInterval? = TestKnobs.value("ALWAYSCONNECT_TEST_CONNECT_HOOK_TIMEOUT")
    static let pushBackoff: [TimeInterval] = TestKnobs.value("ALWAYSCONNECT_TEST_PUSH_BACKOFF").map { [$0] }
        ?? [30, 60, 120, 300]

    /// What the Rust engine calls back into; it keeps this (retained)
    /// until its session is over, even after this shell is gone, so a
    /// stop's completion always runs.
    private final class Box {
        let lock = NSLock()
        var onState: ((SessionDriverClient.State, String) -> Void)?
        var onTerminal: ((TerminalReason) -> Void)?
        var completions: [() -> Void] = []
        var stopRequested = false
    }

    /// A stop was asked for (the user's disconnect, a replacement). The
    /// engine may still be taking its routes and firewall back.
    var stopRequested: Bool { box.lock.lock(); defer { box.lock.unlock() }; return box.stopRequested }

    private let box = Box()
    private var networkChanges: PhysicalNetworkChanges?
    private var systemWake: SystemWakeMonitor?
    private let handle: OpaquePointer

    init(config: Config) {
        _ = NetworkGuard.shared
        let support = config.supportDir ?? Self.defaultSupportDir
        var json: [String: Any] = [
            "server": config.server, "group": config.group, "username": config.username,
            "password": config.password, "scriptPath": config.scriptPath,
            "cookieStorePath": config.cookieStore.fileURL.path, "physicalIf": config.physicalIf,
            "allowNetworks": config.allowNetworks,
            "allowDirectEgressWhenConnected": config.allowDirectEgressWhenConnected,
            "noRoutes": config.noRoutes, "supportDir": support.path,
            "debugChildOutput": config.debugChildOutput, "dropProtection": config.dropProtection,
            "testActive": TestSeam.isActive, "bootSession": BootSession.id ?? "",
            "approvalQuietSecs": Self.approvalQuietSeconds,
            "approvalExpiryMinimum": Self.approvalExpiryMinimum, "pushBackoff": Self.pushBackoff,
        ]
        if let unanswered = Self.approvalUnansweredSeconds {
            json["approvalUnansweredSecs"] = unanswered
            json["approvalUnansweredAwakeSecs"] = unanswered
        }
        if let connectHook = Self.connectHookTimeoutSeconds { json["connectHookTimeoutSecs"] = connectHook }
        if let path = config.openconnectPath { json["openconnectPath"] = path }
        if let cafile = config.cafile { json["cafile"] = cafile }
        if let max = config.maxAttempts { json["maxAttempts"] = max }
        if let tool = TestSeam.tool("openconnect") { json["testOpenconnect"] = tool }
        if let gate = TestSeam.tool("gate") { json["testGate"] = gate }
        if let target = config.loginTarget {
            json["loginHost"] = target.host
            json["loginPort"] = Int(target.port)
            json["loginGateways"] = config.loginGateways
        }
        if let relay = config.relay {
            json["relay"] = ["gatewayIp": relay.gatewayIp, "arguments": relay.arguments(server: config.server)]
        }
        if let text = config.directDomainsText { json["directDomainsText"] = text }
        if let egress = config.egress, let data = try? JSONEncoder().encode(egress) {
            json["egress"] = try? JSONSerialization.jsonObject(with: data)
            if config.dropProtection && egress.isActive {
                json["gateSignatureVerified"] = ClientRequirement.verifiesEgressGate()
            }
        }
        var text = (try? JSONSerialization.data(withJSONObject: json)).map { String(decoding: $0, as: UTF8.self) } ?? "{}"
        let ctx = Unmanaged.passRetained(box).toOpaque()
        var hooks = AcEngineHooks(
            ctx: ctx,
            state: { ctx, state, detail in
                guard let ctx, let detail else { return }
                let box = Unmanaged<Box>.fromOpaque(ctx).takeUnretainedValue()
                let value = SessionDriverClient.State(rawValue: Int(state)) ?? .disconnected
                box.lock.lock(); let handler = box.onState; box.lock.unlock()
                handler?(value, String(cString: detail))
            },
            terminal: { ctx, reason in
                guard let ctx else { return }
                let box = Unmanaged<Box>.fromOpaque(ctx).takeUnretainedValue()
                let value = CLIOrchestrator.terminalReason(reason)
                box.lock.lock(); let handler = box.onTerminal; box.lock.unlock()
                handler?(value)
            },
            networkAvailable: { _ in TestSeam.isActive || PhysicalConnectivity.available() },
            physicalNetwork: { _, router in
                guard let router, let now = PhysicalNetwork.current(keeping: String(cString: router)) else { return nil }
                return strdup("\(now.gateway)|\(now.interface)")
            },
            localDNS: { _, iface in
                guard let iface else { return nil }
                return strdup(LocalDNS.servers(for: String(cString: iface)).joined(separator: ","))
            },
            systemRoots: { _ in
                SystemRoots.ensure(supportDir: CLIOrchestrator.defaultSupportDir).flatMap { strdup($0) }
            },
            verifyBundledCode: { path in
                guard let path, let decoded = String(validatingUTF8: path) else { return 0 }
                return ClientRequirement.verifiesBundledBinary(atPath: decoded) ? 1 : 0
            },
            stopped: { ctx in
                guard let ctx else { return }
                let box = Unmanaged<Box>.fromOpaque(ctx).takeUnretainedValue()
                box.lock.lock(); let done = box.completions; box.completions = []; box.lock.unlock()
                done.forEach { $0() }
            },
            release: { ctx in if let ctx { Unmanaged<Box>.fromOpaque(ctx).release() } })
        handle = ac_oc_new(text, &hooks)!
        ac_oc_set_egress_probe_with_peer(handle, nil) { _, request, length, peer, capacity in
            guard let request, let length else { return nil }
            return EgressProbe.exchange(request, length: length, peerBuffer: peer, capacity: capacity)
        }
        text = String(repeating: " ", count: text.count)
    }

    deinit {
        networkChanges?.cancel()
        systemWake?.cancel()
        ac_oc_free(handle)
    }

    // MARK: - Lifecycle

    func start() {
        if !TestSeam.isActive {
            networkChanges = PhysicalNetworkChanges { [weak self] in
                guard let self else { return }
                ac_oc_network_changed(self.handle)
            }
            systemWake = SystemWakeMonitor { [weak self] in
                guard let self else { return }
                ac_oc_woke(self.handle)
            }
        }
        ac_oc_start(handle)
    }

    /// The network gate's holder name for this engine (§25.2).
    var holder: String { NetworkGuard.take(ac_oc_holder(handle)) ?? "" }

    /// `completion` runs once openconnect has exited and routes and pf
    /// are restored (§25.7). `keepSession`: SIGHUP, no log-off (§30.1).
    func stop(keepSession: Bool = false, completion: (() -> Void)? = nil) {
        networkChanges?.cancel()
        networkChanges = nil
        systemWake?.cancel()
        systemWake = nil
        box.lock.lock()
        box.stopRequested = true
        if let completion { box.completions.append(completion) }
        box.lock.unlock()
        ac_oc_stop(handle, keepSession, completion != nil)
    }

    /// Daemon shutdown: SIGHUP (no log-off), SIGKILL after 2 s.
    func killChild() { ac_oc_kill_child(handle) }

    /// True after `killChild()` marked a stopping engine as abandoned (DESIGN §156, R2-9A).
    var wasAbandoned: Bool { ac_oc_was_abandoned(handle) != 0 }

    func notifyNetworkChanged() { ac_oc_network_changed(handle) }

    func notifySystemWake() { ac_oc_woke(handle) }

    func updateDirectRules(_ text: String) {
        ac_oc_update_direct_domains(handle, text)
    }

    func updateDropProtection(_ on: Bool) { ac_oc_update_drop_protection(handle, on) }

    func updateEgress(_ json: String) { ac_oc_update_egress(handle, json) }
    func recheckEgressFailures(_ group: UInt32) -> Bool { ac_oc_recheck_egress(handle, group) }
    func retryNow() -> Bool { ac_oc_retry_now(handle) }

    /// The gateway's extra question besides the password, waiting for the
    /// user (DESIGN.md §126); nil when nothing waits.
    var loginChallenge: String? { NetworkGuard.take(ac_oc_login_challenge(handle)) }
    /// The user's answer, written once to the waiting login.
    func answerLoginChallenge(_ code: String) -> Bool { ac_oc_answer_challenge(handle, code) == 1 }
    func allowEgressCountry(_ country: String, group: UInt32, started: Double, evidence: String,
                            expected: EgressProtection) -> [String]? {
        guard let cfg = try? JSONEncoder().encode(expected),
              let json = NetworkGuard.take(ac_oc_allow_egress_country(handle, String(decoding: cfg, as: UTF8.self),
                                                                      group, started, country, evidence)) else { return nil }
        return try? JSONDecoder().decode([String].self, from: Data(json.utf8))
    }
    func egressStatus() -> String { NetworkGuard.take(ac_oc_egress_status(handle)) ?? "{}" }

    func updateAllowNetworks(_ networks: [String]) {
        ac_oc_update_allow_networks(handle, networks.joined(separator: ","))
    }

    // MARK: - Facts for the service (diagnostics, panel)

    private struct Info: Decodable {
        var tunnelIf: String?
        var gatewayIps: [String]
        var physicalIf: String
        var tunnelDns: [String]
        var episodeRetries: Int
        var lastError: String?
        var pfError: String?
        var lastTerminal: Int?
        var splitRunning: Bool
        var splitHits: [String]
        var splitAddresses: Int
        var tail: [String]
    }

    private var info: Info? {
        guard let json = NetworkGuard.take(ac_oc_info(handle)) else { return nil }
        return try? JSONDecoder().decode(Info.self, from: Data(json.utf8))
    }

    var episodeRetries: Int { info?.episodeRetries ?? 0 }
    var lastError: String? { info?.lastError }
    var pfError: String? { info?.pfError }
    var lastTerminalReason: TerminalReason? {
        info?.lastTerminal.map { Self.terminalReason(Int32($0)) }
    }
    var tunnelInterface: String? { info?.tunnelIf }
    var gatewayAddresses: [String] { info?.gatewayIps ?? [] }
    var tunnelDnsServers: [String] { info?.tunnelDns ?? [] }
    func dnsCandidateJob(_ request: String) -> OpaquePointer? { ac_dns_candidate_job(handle, nil, request) }

    func runNetworkCheck() -> String { NetworkGuard.take(ac_oc_network_check(handle)) ?? "[]" }
    var redactedLogTail: [String] { info?.tail ?? [] }

    /// (entries, address count); empty when no split is running.
    func splitActivity() -> ([String], Int) {
        guard let info, info.splitRunning else { return ([], 0) }
        return (info.splitHits, info.splitAddresses)
    }

    func rejectGatewayCertificate(_ incident: UInt64) -> Bool { ac_oc_record_gateway_rejection(handle, incident) }
    func noteDatagram(_ flow: String) -> Bool { ac_oc_note_datagram(handle, flow) }
    func setKeyPermissionWaiting(_ waiting: Bool) -> Bool { ac_oc_set_key_permission_waiting(handle, waiting ? 1 : 0) }
    func hasVerifiedTunnel(_ incident: UInt64) -> Bool { ac_oc_verified_tunnel(handle, incident) }
    func splitStatusJSON() -> String { NetworkGuard.take(ac_oc_split_status(handle)) ?? "{}" }

    /// The connections page for this session (§28.7).
    func connectionsJSON() -> String { NetworkGuard.take(ac_oc_connections_json(handle)) ?? "[]" }

    static func connectionsJSONWithoutEngine() -> String { NetworkGuard.take(ac_oc_connections_json(nil)) ?? "[]" }

    // MARK: - Without an engine

    static var defaultSupportDir: URL {
        CookieStore.defaultFileURL.deletingLastPathComponent()
    }

    /// Non-blocking snapshot for read-only status XPC only (DESIGN §141, §144).
    static func localNetworkHeldSnapshot() -> Bool {
        _ = NetworkGuard.shared
        return ac_oc_local_network_held_snapshot(defaultSupportDir.path)
    }

    /// Authoritative locked check for Helper decisions (DESIGN §144).
    static func localNetworkHeldLocked() -> Bool {
        _ = NetworkGuard.shared
        return ac_oc_local_network_held_locked(defaultSupportDir.path)
    }

    enum IdleExitAction: UInt32 {
        case wait = 0
        case exitClean = 1
        case retryLedger = 2
        case exitWithPendingLedger = 3
    }

    /// Rust idle-exit step (DESIGN §153.3, R2-11A).
    static func idleExitStep(
        sessionIdle: Bool,
        idleChecks: inout UInt32,
        ledgerRetries: inout UInt32,
        allowLedgerRetry: Bool,
        supportDir: URL = defaultSupportDir
    ) -> IdleExitAction {
        _ = NetworkGuard.shared
        let raw = ac_oc_idle_exit_step(
            supportDir.path,
            sessionIdle ? 1 : 0,
            &idleChecks,
            &ledgerRetries,
            allowLedgerRetry ? 1 : 0
        )
        return IdleExitAction(rawValue: raw) ?? .wait
    }

    /// Daemon start (§26.3): "none", "dropped" or "restored".
    @discardableResult
    static func undoJournalAtStart(supportDir: URL = defaultSupportDir) -> String {
        NetworkGuard.take(ac_oc_undo_journal_at_start(supportDir.path, BootSession.id ?? "",
                                                      TestSeam.isActive)) ?? "none"
    }

    /// Restore leftover routes and tunnel DNS after a force-killed engine
    /// without releasing PF / drop protection (DESIGN §156, R2-9A).
    static func restoreRoutesKeepingGuard(proxyOnlyActive: Bool) {
        _ = NetworkGuard.shared
        ac_oc_restore_routes_keeping_guard(defaultSupportDir.path, BootSession.id ?? "",
                                           TestSeam.isActive ? 1 : 0, proxyOnlyActive ? 1 : 0)
    }

    /// Release with no engine running (§20.4, §25.2).
    static func restoreLocalNetworkWithoutEngine(reason: String, proxyOnlyActive: Bool) {
        _ = NetworkGuard.shared
        ac_oc_restore_without_engine(reason, defaultSupportDir.path, BootSession.id ?? "",
                                     TestSeam.isActive ? 1 : 0, proxyOnlyActive ? 1 : 0)
    }

    static func shellQuoted(_ value: String) -> String {
        "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    static func redact(_ line: String) -> String { NetworkGuard.take(ac_oc_redact(line)) ?? "" }
}

struct AcEngineHooks {
    var ctx: UnsafeMutableRawPointer?
    var state: @convention(c) (UnsafeMutableRawPointer?, Int32, UnsafePointer<CChar>?) -> Void
    var terminal: @convention(c) (UnsafeMutableRawPointer?, Int32) -> Void
    var networkAvailable: @convention(c) (UnsafeMutableRawPointer?) -> Bool
    var physicalNetwork: @convention(c) (UnsafeMutableRawPointer?, UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>?
    var localDNS: @convention(c) (UnsafeMutableRawPointer?, UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>?
    var systemRoots: @convention(c) (UnsafeMutableRawPointer?) -> UnsafeMutablePointer<CChar>?
    var verifyBundledCode: @convention(c) (UnsafePointer<CChar>?) -> UInt32
    var stopped: @convention(c) (UnsafeMutableRawPointer?) -> Void
    var release: @convention(c) (UnsafeMutableRawPointer?) -> Void
}

@_silgen_name("ac_oc_new")
func ac_oc_new(_ config: UnsafePointer<CChar>, _ hooks: UnsafePointer<AcEngineHooks>) -> OpaquePointer?
@_silgen_name("ac_oc_free") func ac_oc_free(_ e: OpaquePointer)
@_silgen_name("ac_oc_start") func ac_oc_start(_ e: OpaquePointer)
@_silgen_name("ac_oc_stop") private func ac_oc_stop_c32(_ e: OpaquePointer, _ keepSession: UInt32, _ notify: UInt32)
/// Bool and 8/16-bit values cross to Rust as 32-bit integers (DESIGN.md §79.5).
func ac_oc_stop(_ e: OpaquePointer, _ keepSession: Bool, _ notify: Bool) { ac_oc_stop_c32(e, keepSession ? 1 : 0, notify ? 1 : 0) }
@_silgen_name("ac_oc_kill_child") func ac_oc_kill_child(_ e: OpaquePointer)
@_silgen_name("ac_oc_was_abandoned") func ac_oc_was_abandoned(_ e: OpaquePointer) -> UInt32
@_silgen_name("ac_oc_update_direct_domains") func ac_oc_update_direct_domains(_ e: OpaquePointer, _ d: UnsafePointer<CChar>)
@_silgen_name("ac_oc_update_drop_protection") private func ac_oc_update_drop_protection_c32(_ e: OpaquePointer, _ on: UInt32)
/// Bool and 8/16-bit values cross to Rust as 32-bit integers (DESIGN.md §79.5).
func ac_oc_update_drop_protection(_ e: OpaquePointer, _ on: Bool) { ac_oc_update_drop_protection_c32(e, on ? 1 : 0) }
@_silgen_name("ac_oc_set_egress_probe_with_peer")
func ac_oc_set_egress_probe_with_peer(_ e: OpaquePointer, _ ctx: UnsafeMutableRawPointer?,
    _ probe: @convention(c) (UnsafeMutableRawPointer?, UnsafePointer<CChar>?, UnsafeMutablePointer<Int>?, UnsafeMutablePointer<UInt8>?, Int) -> UnsafeMutablePointer<UInt8>?)
@_silgen_name("ac_oc_recheck_egress")
private func ac_oc_recheck_egress(_ e: OpaquePointer, _ group: UInt32) -> Bool
@_silgen_name("ac_oc_retry_now")
private func ac_oc_retry_now(_ e: OpaquePointer) -> Bool
@_silgen_name("ac_oc_login_challenge")
private func ac_oc_login_challenge(_ e: OpaquePointer) -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_oc_answer_challenge")
private func ac_oc_answer_challenge(_ e: OpaquePointer, _ code: UnsafePointer<CChar>) -> UInt32
@_silgen_name("ac_oc_allow_egress_country")
private func ac_oc_allow_egress_country(_ e: OpaquePointer, _ cfg: UnsafePointer<CChar>, _ group: UInt32, _ started: Double,
                                        _ country: UnsafePointer<CChar>, _ evidence: UnsafePointer<CChar>) -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_oc_update_egress")
func ac_oc_update_egress(_ e: OpaquePointer, _ json: UnsafePointer<CChar>)
@_silgen_name("ac_oc_egress_status")
func ac_oc_egress_status(_ e: OpaquePointer) -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_egress_config_valid")
func ac_egress_config_valid(_ json: UnsafePointer<CChar>) -> Bool
@_silgen_name("ac_oc_update_allow_networks") func ac_oc_update_allow_networks(_ e: OpaquePointer, _ n: UnsafePointer<CChar>)
@_silgen_name("ac_oc_holder") func ac_oc_holder(_ e: OpaquePointer) -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_oc_split_status") func ac_oc_split_status(_ e: OpaquePointer) -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_oc_info") func ac_oc_info(_ e: OpaquePointer) -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_oc_connections_json")
func ac_oc_connections_json(_ e: OpaquePointer?) -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_oc_redact") func ac_oc_redact(_ line: UnsafePointer<CChar>) -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_oc_local_network_held_snapshot")
private func ac_oc_local_network_held_snapshot(_ support: UnsafePointer<CChar>) -> Bool
@_silgen_name("ac_oc_local_network_held_locked")
private func ac_oc_local_network_held_locked(_ support: UnsafePointer<CChar>) -> Bool
@_silgen_name("ac_oc_idle_exit_step")
private func ac_oc_idle_exit_step(
    _ support: UnsafePointer<CChar>,
    _ sessionIdle: UInt32,
    _ idleChecks: UnsafeMutablePointer<UInt32>,
    _ ledgerRetries: UnsafeMutablePointer<UInt32>,
    _ allowLedgerRetry: UInt32
) -> UInt32

@_silgen_name("ac_oc_undo_journal_at_start")
private func ac_oc_undo_journal_at_start_c32(_ support: UnsafePointer<CChar>, _ boot: UnsafePointer<CChar>, _ testActive: UInt32) -> UnsafeMutablePointer<CChar>?
/// Bool and 8/16-bit values cross to Rust as 32-bit integers (DESIGN.md §79.5).
func ac_oc_undo_journal_at_start(_ support: UnsafePointer<CChar>, _ boot: UnsafePointer<CChar>, _ testActive: Bool) -> UnsafeMutablePointer<CChar>? { ac_oc_undo_journal_at_start_c32(support, boot, testActive ? 1 : 0) }
@_silgen_name("ac_oc_restore_routes_keeping_guard")
private func ac_oc_restore_routes_keeping_guard(_ support: UnsafePointer<CChar>, _ boot: UnsafePointer<CChar>, _ testActive: UInt32, _ proxyOnlyActive: UInt32)
@_silgen_name("ac_oc_restore_without_engine")
private func ac_oc_restore_without_engine(_ reason: UnsafePointer<CChar>, _ support: UnsafePointer<CChar>, _ boot: UnsafePointer<CChar>, _ testActive: UInt32, _ proxyOnlyActive: UInt32)
/// Bool and 8/16-bit values cross to Rust as 32-bit integers (DESIGN.md §79.5).

@_silgen_name("ac_oc_network_changed")
func ac_oc_network_changed(_ engine: OpaquePointer)

@_silgen_name("ac_oc_woke")
func ac_oc_woke(_ engine: OpaquePointer)

@_silgen_name("ac_oc_network_check")
func ac_oc_network_check(_ engine: OpaquePointer) -> UnsafeMutablePointer<CChar>?

@_silgen_name("ac_oc_record_gateway_rejection") private func ac_oc_record_gateway_rejection(_ engine: OpaquePointer, _ incident: UInt64) -> Bool

@_silgen_name("ac_oc_note_datagram") private func ac_oc_note_datagram(_ engine: OpaquePointer, _ flow: UnsafePointer<CChar>) -> Bool
@_silgen_name("ac_oc_set_key_permission_waiting") private func ac_oc_set_key_permission_waiting(_ engine: OpaquePointer, _ waiting: UInt32) -> Bool
@_silgen_name("ac_oc_verified_tunnel") private func ac_oc_verified_tunnel(_ engine: OpaquePointer, _ incident: UInt64) -> Bool
