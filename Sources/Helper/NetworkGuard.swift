import Foundation

/// The network gate (DESIGN.md §25.2, §25.8): the only code that writes
/// pf. The gate itself — holders and staleness, guard.json, the pf enable
/// token, adoption after a restart in the same boot (never a block at
/// boot), the grace period without an App, the direct-address table and
/// every pfctl call — is Rust (core/src/network_guard.rs, §32.12). This
/// is the service's shell, with the interface the engines and the
/// session always used.
final class NetworkGuard {
    static let shared = NetworkGuard()

    struct Inputs: Codable, Equatable {
        var tunnelIf: String
        var gatewayIps: [String]
        var physicalIf: String
        var allowNetworks: [String]
        /// Plan v2 (§25.8): port 53 passes to these only.
        var localDNSServers: [String] = []
        var tunnelDNSServers: [String] = []
        /// Plan v2 (§25.8): declare and pass `<ac_direct>`.
        var directTable: Bool = false
        var strictDNS: Bool = false
        var blockDirect: Bool = false
        var loginPort: UInt16?
    }

    /// guard.json as written (the harness writes records of earlier runs).
    struct Record: Codable {
        var bootSession: String
        var token: String?
        var holder: String
        var connected: Bool
        var inputs: Inputs
        var direct: [String]?
    }

    static let directTableName = "ac_direct"

    struct Release: Codable {
        var reason: String
        var at: Date
    }

    enum Reason {
        static let user = "user"
        static let appGone = "app-gone"
        static let reboot = "reboot"
        static let upgrade = "upgrade"
        static let serviceStopped = "service-stopped"
    }

    /// How long a hold outlives its last App (DESIGN.md §25.2).
    static var graceSeconds: TimeInterval = {
        if TestSeam.isActive,
           let value = ProcessInfo.processInfo.environment["ALWAYSCONNECT_TEST_GRACE"],
           let seconds = TimeInterval(value) {
            return seconds
        }
        return 120
    }()

    /// Called off the gate's thread when a hold outlived its owner.
    var onGraceExpired: (() -> Void)?

    private init() {
        let pfctl: String? = TestSeam.isActive ? TestSeam.tool("pfctl")
            : ["/sbin/pfctl", "/usr/sbin/pfctl"].first { FileManager.default.isExecutableFile(atPath: $0) }
        ac_guard_init(CLIOrchestrator.defaultSupportDir.path, BootSession.id ?? "",
                      UInt64(Self.graceSeconds * 1000), pfctl, {
            DispatchQueue.global().async { NetworkGuard.shared.onGraceExpired?() }
        })
    }

    // MARK: - Holders

    func newOwnHolder() -> String { Self.take(ac_guard_new_own_holder()) ?? "own:0" }

    /// Load `connected` (physical egress open) or the blocking set for
    /// `holder`. Nil on success (or when the holder is stale), else the
    /// panel's red pf line.
    @discardableResult
    func apply(holder: String, connected: Bool, inputs: Inputs) -> String? {
        guard let json = try? JSONEncoder().encode(inputs) else { return "pf 兜底未生效：规则生成被拒" }
        return Self.take(ac_guard_apply(holder, connected, String(decoding: json, as: UTF8.self)))
    }

    func installLogin(holder: String, physical: String, gateways: [String],
                      port: UInt16, verify: Bool) -> String? {
        Self.take(ac_guard_login(holder, physical, gateways.joined(separator: ","), port, verify))
    }

    enum LoginDeadlineStatus: Int32 {
        // A finished ticket can still have stopped login under verified empty rules.
        case stale = 0, pending, timedOutBlocked, protectionUnconfirmed, finished
    }

    /// `deadline` is the connection intent's absolute DispatchTime uptime.
    /// Zero requires the service to skip preparation while direct.
    func armLoginDeadline(holder: String, physical: String, port: UInt16, deadline: UInt64) -> UInt64 {
        ac_guard_arm_login_deadline(holder, physical, port, deadline)
    }

    /// Nil confirms the strict rules and old state for this live ticket.
    /// An empty list commits protection after a failed preparation.
    func finishLoginDeadline(_ token: UInt64, gateways: [String]) -> String? {
        Self.take(ac_guard_finish_login_deadline(token, gateways.joined(separator: ",")))
    }

    func loginDeadlineStatus(_ token: UInt64) -> LoginDeadlineStatus {
        LoginDeadlineStatus(rawValue: ac_guard_login_deadline_status(token)) ?? .stale
    }

    func loginDeadlineError(_ token: UInt64) -> String? {
        Self.take(ac_guard_login_deadline_error(token))
    }

    var hasPendingLoginDeadlineLocked: Bool { ac_guard_has_pending_login_deadline_locked() }

    /// Cancel the matching deadline without changing any installed rules.
    func cancelLoginDeadline(_ token: UInt64) { ac_guard_cancel_login_deadline(token) }

    /// Let go of `holder`'s set; nil = whatever is held.
    func release(holder: String?, reason: String) { ac_guard_release(holder, reason) }

    /// Atomically suppress PF loads for current own holders and release any
    /// active hold under the same state lock (DESIGN §144.4).
    @discardableResult
    func disableDropProtectionAndRelease(reason: String) -> Bool {
        ac_guard_disable_drop_protection_and_release(reason)
    }

    /// Re-allow PF loads for active own holders under the state lock (DESIGN §144.4).
    func enableDropProtection() { ac_guard_enable_drop_protection() }

    /// Non-blocking snapshots for read-only status XPC only (DESIGN §141, §144, §145.3).
    var isBlockingOwnSnapshot: Bool { ac_guard_is_blocking_own_snapshot() }
    var isConfirmedSnapshot: Bool { ac_guard_is_confirmed_snapshot() }

    /// Authoritative locked readers for Helper decisions (DESIGN §144).
    var isHoldingLocked: Bool { ac_guard_is_holding_locked() }

    var heldLocked: (holder: String, inputs: Inputs)? {
        struct Held: Decodable { var holder: String; var inputs: Inputs }
        guard let json = Self.take(ac_guard_held_locked()),
              let held = try? JSONDecoder().decode(Held.self, from: Data(json.utf8)) else { return nil }
        return (held.holder, held.inputs)
    }

    enum GatewayLookupContext: Equatable {
        case blocked
        case allowed(Inputs?)
    }

    /// Decode Rust's locked gateway-lookup response. Missing JSON, decode
    /// errors and unknown statuses fail closed (`.blocked`); only an explicit
    /// `"disabled"` (guard not initialized) or `"allowed"` permits lookup (§144).
    static func decodeGatewayLookupContext(_ json: String?) -> GatewayLookupContext {
        struct Payload: Decodable { var status: String; var context: Inputs? }
        guard let json,
              let payload = try? JSONDecoder().decode(Payload.self, from: Data(json.utf8)) else {
            return .blocked
        }
        switch payload.status {
        case "disabled": return .allowed(nil)
        case "allowed": return .allowed(payload.context)
        default: return .blocked
        }
    }

    func gatewayLookupContextLocked() -> GatewayLookupContext {
        Self.decodeGatewayLookupContext(Self.take(ac_gateway_lookup_context_locked()))
    }

    func supersedeOwnHolders() { ac_guard_supersede_own_holders() }

    @discardableResult
    func updateHeldAllowNetworks(_ networks: [String]) -> Bool {
        ac_guard_update_held_allow_networks(networks.joined(separator: ","))
    }

    func updateLoginNetworks(_ rules: String) -> String? {
        Self.take(ac_guard_update_login_networks(rules))
    }

    // MARK: - Direct-address table (plan v2, DESIGN.md §25.8)

    /// In pf when this returns true; invalid entries fail the whole call.
    @discardableResult
    func addDirect(_ ips: [String]) -> Bool { ac_guard_add_direct(ips.joined(separator: ",")) }

    func removeDirect(_ ips: [String]) { ac_guard_remove_direct(ips.joined(separator: ",")) }

    func flushDirect() { ac_guard_flush_direct() }

    var directAddressesLocked: [String] {
        (Self.take(ac_guard_direct_addresses_locked()) ?? "").split(separator: ",").map(String.init)
    }

    /// IPv4 or IPv6 literal (inet_pton), the only gateway form pf accepts.
    static func isIPAddress(_ value: String) -> Bool {
        var v4 = in_addr()
        var v6 = in6_addr()
        return inet_pton(AF_INET, value, &v4) == 1 || inet_pton(AF_INET6, value, &v6) == 1
    }

    var holderLocked: String? { Self.take(ac_guard_holder_locked()) }

    /// JSON string value of the old-connection notice (§94.2), if any.
    var oldStateNoticeJSON: String? { Self.take(ac_guard_old_state_notice_json()) }

    /// Cached JSON object of pre-protection Skywalk user-space flows (§163), O(1).
    var preProtectionFlowsJSON: String? { Self.take(ac_skywalk_residuals_json()) }

    var lastRelease: Release? {
        guard let json = Self.take(ac_guard_last_release()) else { return nil }
        return try? JSONDecoder.iso.decode(Release.self, from: Data(json.utf8))
    }

    // MARK: - Owner and service start

    func ownerAttached() { ac_guard_owner_attached() }

    @discardableResult
    func ownerLost(sessionActive: Bool = false) -> Bool { ac_guard_owner_lost(sessionActive) }

    /// The service's 15 s check: a grace clock whose thread could not start
    /// goes on with the time it has left (§169).
    func checkGrace() { ac_guard_check_grace() }

    func adoptAtStart() { ac_guard_adopt_at_start() }

    static func text(connected: Bool, inputs: Inputs) -> String? {
        guard let json = try? JSONEncoder().encode(inputs) else { return nil }
        return take(ac_guard_text(connected, String(decoding: json, as: UTF8.self)))
    }

    static func take(_ raw: UnsafeMutablePointer<CChar>?) -> String? {
        guard let raw else { return nil }
        defer { ac_string_free(raw) }
        return String(cString: raw)
    }
}

extension JSONEncoder {
    static var iso: JSONEncoder {
        let e = JSONEncoder()
        e.dateEncodingStrategy = .iso8601
        return e
    }
}

extension JSONDecoder {
    static var iso: JSONDecoder {
        let d = JSONDecoder()
        d.dateDecodingStrategy = .iso8601
        return d
    }
}

extension NetworkGuard.Inputs {
    private enum CodingKeys: String, CodingKey {
        case loginPort
        case tunnelIf, gatewayIps, physicalIf, allowNetworks, localDNSServers, tunnelDNSServers, directTable, strictDNS, blockDirect
    }

    /// Older records omit optional DNS and table fields (synthesized
    /// Codable would throw, AGENTS.md).
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        tunnelIf = try c.decode(String.self, forKey: .tunnelIf)
        gatewayIps = try c.decode([String].self, forKey: .gatewayIps)
        physicalIf = try c.decode(String.self, forKey: .physicalIf)
        allowNetworks = try c.decode([String].self, forKey: .allowNetworks)
        localDNSServers = try c.decodeIfPresent([String].self, forKey: .localDNSServers) ?? []
        tunnelDNSServers = try c.decodeIfPresent([String].self, forKey: .tunnelDNSServers) ?? []
        directTable = try c.decodeIfPresent(Bool.self, forKey: .directTable) ?? false
        strictDNS = try c.decodeIfPresent(Bool.self, forKey: .strictDNS) ?? false
        blockDirect = try c.decodeIfPresent(Bool.self, forKey: .blockDirect) ?? false
        loginPort = try c.decodeIfPresent(UInt16.self, forKey: .loginPort)
    }
}

@_silgen_name("ac_guard_init")
func ac_guard_init(_ supportDir: UnsafePointer<CChar>, _ boot: UnsafePointer<CChar>, _ graceMs: UInt64,
                   _ pfctl: UnsafePointer<CChar>?, _ graceExpired: (@convention(c) () -> Void)?)
@_silgen_name("ac_guard_new_own_holder") func ac_guard_new_own_holder() -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_guard_old_state_notice_json") func ac_guard_old_state_notice_json() -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_guard_arm_login_deadline")
private func ac_guard_arm_login_deadline_c32(_ holder: UnsafePointer<CChar>, _ physical: UnsafePointer<CChar>, _ port: UInt32, _ deadline: UInt64) -> UInt64
/// Bool and 8/16-bit values cross to Rust as 32-bit integers (DESIGN.md §79.5).
func ac_guard_arm_login_deadline(_ holder: UnsafePointer<CChar>, _ physical: UnsafePointer<CChar>, _ port: UInt16, _ deadline: UInt64) -> UInt64 { ac_guard_arm_login_deadline_c32(holder, physical, UInt32(port), deadline) }
@_silgen_name("ac_guard_finish_login_deadline")
func ac_guard_finish_login_deadline(_ token: UInt64, _ gateways: UnsafePointer<CChar>) -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_guard_login_deadline_status") func ac_guard_login_deadline_status(_ token: UInt64) -> Int32
@_silgen_name("ac_guard_login_deadline_error") func ac_guard_login_deadline_error(_ token: UInt64) -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_guard_has_pending_login_deadline_locked") func ac_guard_has_pending_login_deadline_locked() -> Bool
@_silgen_name("ac_guard_cancel_login_deadline") func ac_guard_cancel_login_deadline(_ token: UInt64)
@_silgen_name("ac_guard_apply")
private func ac_guard_apply_c32(_ holder: UnsafePointer<CChar>, _ connected: UInt32, _ inputs: UnsafePointer<CChar>) -> UnsafeMutablePointer<CChar>?
/// Bool and 8/16-bit values cross to Rust as 32-bit integers (DESIGN.md §79.5).
func ac_guard_apply(_ holder: UnsafePointer<CChar>, _ connected: Bool, _ inputs: UnsafePointer<CChar>) -> UnsafeMutablePointer<CChar>? { ac_guard_apply_c32(holder, connected ? 1 : 0, inputs) }
@_silgen_name("ac_guard_release") func ac_guard_release(_ holder: UnsafePointer<CChar>?, _ reason: UnsafePointer<CChar>)
@_silgen_name("ac_guard_disable_drop_protection_and_release") func ac_guard_disable_drop_protection_and_release(_ reason: UnsafePointer<CChar>) -> Bool
@_silgen_name("ac_guard_enable_drop_protection") func ac_guard_enable_drop_protection()
@_silgen_name("ac_guard_is_holding_locked") func ac_guard_is_holding_locked() -> Bool
@_silgen_name("ac_guard_is_blocking_own_snapshot") func ac_guard_is_blocking_own_snapshot() -> Bool
@_silgen_name("ac_guard_is_confirmed_snapshot") func ac_guard_is_confirmed_snapshot() -> Bool
@_silgen_name("ac_guard_held_locked") func ac_guard_held_locked() -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_gateway_lookup_context_locked") func ac_gateway_lookup_context_locked() -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_guard_holder_locked") func ac_guard_holder_locked() -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_guard_supersede_own_holders") func ac_guard_supersede_own_holders()
@_silgen_name("ac_guard_update_held_allow_networks") func ac_guard_update_held_allow_networks(_ n: UnsafePointer<CChar>) -> Bool
@_silgen_name("ac_guard_update_login_networks")
private func ac_guard_update_login_networks(_ rules: UnsafePointer<CChar>) -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_guard_add_direct") func ac_guard_add_direct(_ ips: UnsafePointer<CChar>) -> Bool
@_silgen_name("ac_guard_remove_direct") func ac_guard_remove_direct(_ ips: UnsafePointer<CChar>)
@_silgen_name("ac_guard_flush_direct") func ac_guard_flush_direct()
@_silgen_name("ac_guard_direct_addresses_locked") func ac_guard_direct_addresses_locked() -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_guard_last_release") func ac_guard_last_release() -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_guard_owner_attached") func ac_guard_owner_attached()
@_silgen_name("ac_guard_owner_lost") private func ac_guard_owner_lost_c32(_ sessionActive: UInt32) -> Bool
/// Bool and 8/16-bit values cross to Rust as 32-bit integers (DESIGN.md §79.5).
func ac_guard_owner_lost(_ sessionActive: Bool) -> Bool { ac_guard_owner_lost_c32(sessionActive ? 1 : 0) }
@_silgen_name("ac_guard_adopt_at_start") func ac_guard_adopt_at_start()
@_silgen_name("ac_guard_check_grace") private func ac_guard_check_grace()
@_silgen_name("ac_skywalk_residuals_json") private func ac_skywalk_residuals_json() -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_guard_text")
private func ac_guard_text_c32(_ connected: UInt32, _ inputs: UnsafePointer<CChar>) -> UnsafeMutablePointer<CChar>?
/// Bool and 8/16-bit values cross to Rust as 32-bit integers (DESIGN.md §79.5).
func ac_guard_text(_ connected: Bool, _ inputs: UnsafePointer<CChar>) -> UnsafeMutablePointer<CChar>? { ac_guard_text_c32(connected ? 1 : 0, inputs) }


@_silgen_name("ac_guard_login")
private func ac_guard_login_c32(_ holder: UnsafePointer<CChar>, _ physical: UnsafePointer<CChar>, _ gateways: UnsafePointer<CChar>, _ port: UInt32, _ verify: UInt32) -> UnsafeMutablePointer<CChar>?
/// Bool and 8/16-bit values cross to Rust as 32-bit integers (DESIGN.md §79.5).
private func ac_guard_login(_ holder: UnsafePointer<CChar>, _ physical: UnsafePointer<CChar>, _ gateways: UnsafePointer<CChar>, _ port: UInt16, _ verify: Bool) -> UnsafeMutablePointer<CChar>? { ac_guard_login_c32(holder, physical, gateways, UInt32(port), verify ? 1 : 0) }
