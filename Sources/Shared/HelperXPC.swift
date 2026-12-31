import Foundation

/// Shared XPC contract between the App and the privileged Helper
/// (DESIGN.md §16.1/§16.9). This file is compiled into BOTH targets
/// (Sources/Shared is in the App's and the Helper's source lists),
/// so the protocol, service name, and state codes cannot drift apart.
///
/// State codes match the Rust session driver (ffi.rs encode_state):
///   0 Disconnected, 1 Connecting, 2 Authenticating,
///   3 AwaitingApproval, 4 Connected, 5 Reconnecting.
/// There is no seventh state: a credentials rejection is reported as
/// the error detail on a terminal callback, not as a state.

let AlwaysConnectHelperMachService = "com.alwaysconnect.app.helper"

/// App -> Helper. All methods carry a reply block, as NSXPC requires
/// for two-way calls.
@objc protocol AlwaysConnectHelperProtocol {
    /// Start (or restart) a session. Credentials travel over XPC and
    /// live only in Helper memory; they are never written to disk.
    /// Reply: true when the engine accepted the request.
    func connect(
        server: String,
        group: String,
        username: String,
        password: String,
        withReply reply: @escaping (Bool) -> Void
    )
    /// User-confirmed manual disconnect: stop the CLI, restore the
    /// local network, unload pf.
    func disconnect(withReply reply: @escaping () -> Void)
    /// Current state code + human-readable detail (reason + next step,
    /// never a raw error dump, never a credential).
    func getStatus(withReply reply: @escaping (Int, String) -> Void)
    /// Rule tester (DESIGN.md §十八): evaluate one input against a
    /// rule set with the Rust engine. rulesJSON is a JSON array of
    /// Rule; defaultMode is 0 = secure, 1 = split. Reply: direction
    /// code (0 = VPN, 1 = direct, -1 = bad input) + reason code
    /// (see rules::resolve). The App passes its rules explicitly so
    /// the root daemon never has to read the user's App Groups
    /// container, which it cannot reliably resolve.
    func evaluateRule(
        app: String,
        domain: String,
        ip: String,
        rulesJSON: String,
        defaultMode: Int,
        withReply reply: @escaping (Int, String) -> Void
    )
    /// Traffic counters for the Statistics page: bytes in/out on the
    /// tunnel interface, plus the interface name ("" when down).
    func getStats(withReply reply: @escaping (Int64, Int64, String) -> Void)
    /// Leak self-check (UI-DESIGN.md §五诊断页): JSON array of
    /// {item, passed, detail}. Items: default route via tunnel, pf
    /// anchor loaded, gateway reachable via the physical interface,
    /// plus a tunnel-DNS verdict: the engine compares the tunnel DNS
    /// set plumbed from the connect hook against the system resolver
    /// list (DESIGN.md §十九). When the gateway never sent a DNS
    /// set, the DNS row is informational, not a verdict.
    func runLeakCheck(withReply reply: @escaping (String) -> Void)
    /// Gateway bootstrap only: physical-interface DNS in the root service.
    /// Same signing/uid requirement as every message; 3-second App fallback.
    func resolveGatewayIPv4(_ host: String, withReply reply: @escaping ([String]) -> Void)
    /// Live pf allowlist update (DESIGN.md §十九): replace the
    /// networks the connected/blocking pf sets let out directly.
    /// The App calls this right after connect accepts and whenever
    /// the user edits the list in Settings; the Helper reloads the
    /// currently loaded pf set with the new list, no reconnect.
    /// Reply: true when an engine is running and the list was
    /// applied (invalid CIDRs are dropped by the Helper).
    func updateAllowNetworks(_ networks: [String], withReply reply: @escaping (Bool) -> Void)
    /// Session info for the panel and notifications (DESIGN.md
    /// §十九): terminal reason code (0 = none/ongoing, 1 = manual
    /// stop, 2 = credentials rejected, 3 = attempts exhausted,
    /// 4 = trusted bundled component missing, 5 = phone confirmation
    /// failed twice after the password was taken, DESIGN.md §43) and
    /// retries in the current drop episode (0 when connected or
    /// never dropped). The App queries this after a push lands on
    /// Reconnecting or on a terminal Disconnected, so the panel's
    /// retry count and the rejection notification rest on a code,
    /// never on matching free-form detail text.
    func getSessionInfo(withReply reply: @escaping (Int, Int) -> Void)
    /// Whether the local network is still held closed (DESIGN.md
    /// §20.9): pf state or route state left on disk by a session that
    /// no manual disconnect has undone. True while connected too; the
    /// App uses it when the state is Disconnected — after credentials
    /// were rejected mid-drop, or after a Helper restart reloaded the
    /// blocking set — to offer the manual disconnect that restores
    /// the network instead of showing "本地网络" while still blocked.
    func getNetworkHeld(withReply reply: @escaping (Bool) -> Void)
    /// Whether the service holds a blocking rule set for the own connection (§103).
    func getOwnProtectionHeld(withReply reply: @escaping (Bool) -> Void)
    /// §89.2: one pending recovery per Mac. Deadline is Unix seconds.
    /// Both methods are authenticated by the regular Helper XPC listener.
    func armNetworkFallback(_ deadline: Int64, withReply reply: @escaping (Bool, String) -> Void)
    func disarmNetworkFallback(withReply reply: @escaping (Bool, String) -> Void)
    /// Own-connection engine (DESIGN.md §二十三): the next connect goes
    /// through the App's certificate relay on 127.0.0.1. gatewayIp is
    /// the gateway IPv4 the relay pinned, serverPin the relay's
    /// listener pin (pin-sha256:...). Empty gatewayIp = connect
    /// straight to the gateway again. Reply: the PEM certificate
    /// openconnect will present to the relay (the relay accepts no
    /// other client); "" when the settings were invalid or the
    /// certificate could not be made, and after a clear.
    /// Installs the pre-login firewall before any VPN connection or DNS lookup.
    /// The candidate, if provided, was TLS-verified before this login intent.
    /// Scope a rejected handshake and its later tunnel verification to the same relay and incident.
    func noteRelayDatagram(_ serverPin: String, flow: String, withReply reply: @escaping (Bool) -> Void)
    /// App is waiting for the user to allow the client certificate private key
    /// in the keychain; pause the engine's silent-gateway session drop timer (F-16).
    func noteRelayKeyPermission(_ serverPin: String, waiting: Bool, withReply reply: @escaping (Bool) -> Void)
    func recordGatewayRejection(_ serverPin: String, incident: UInt64, withReply reply: @escaping (Bool) -> Void)
    func hasVerifiedRelayTunnel(_ serverPin: String, incident: UInt64, withReply reply: @escaping (Bool) -> Void)
    func gatewayCertificateRejected(_ serverPin: String, withReply reply: @escaping (Bool) -> Void)
    /// True if this server already has a usable peer from an authenticated session.
    func hasTrustedLoginGateway(_ server: String, withReply reply: @escaping (Bool) -> Void)
    /// 1 = usable peer, 0 = confirmed miss, -1 = unreadable or invalid.
    func getLoginGatewayReadiness(_ server: String, withReply reply: @escaping (Int) -> Void)
    /// Deadline is monotonic and includes time spent waiting for the service.
    /// A nonzero ticket permits one bounded TLS preparation. A zero ticket returns the protection result.
    func requestProtectedLogin(_ server: String, candidate: String, rejected: Bool,
                               allowPreparation: Bool, deadline: UInt64,
                               withReply reply: @escaping (UInt64, Bool, [String], String) -> Void)
    func finishProtectedLogin(_ ticket: UInt64, candidate: String,
                              withReply reply: @escaping (Bool, [String], String) -> Void)
    func beginProtectedLogin(_ server: String, candidate: String,
                             withReply reply: @escaping (Bool, [String], String) -> Void)
    /// Drop a cached gateway peer that failed to answer (DESIGN.md §137, F-08).
    /// Only called on a matching service with a 3-second timeout.
    func forgetLoginGatewayAddress(_ server: String, address: String,
                                   withReply reply: @escaping (Bool) -> Void)
    func prepareRelay(gatewayIp: String, serverPin: String,
                      withReply reply: @escaping (String) -> Void)
    /// Own connection's domain split (DESIGN.md §26.5): the names (and
    /// their subdomains) that go out the local network. Takes effect at
    /// once in a running session, else at the next connect. Reply: true.
    func setDirectDomains(_ domains: [String], withReply reply: @escaping (Bool) -> Void)
    /// The same list as one newline-joined text, expanded by the App's
    /// Rust core (DESIGN.md §66.30): neither process holds the entries as
    /// separate strings. Only sent to a background service built with it
    /// (HelperInstaller.installedHelperOutdated is false). Reply: true.
    func setDirectRuleText(_ text: String, withReply reply: @escaping (Bool) -> Void)
    /// What the split did in the running session (DESIGN.md §26.12): the
    /// list entries looked up so far (latest first, at most 20), how
    /// many addresses went out the local network, and whether an
    /// own-connection engine exists at all.
    func getSplitActivity(withReply reply: @escaping ([String], Int, Bool) -> Void)
    /// Additive structured split status, including visible capacity warnings.
    /// The client asks only an exactly matching service, with a 3-second limit.
    func getSplitStatus(withReply reply: @escaping (String) -> Void)
    func sampleDNSCandidate(_ request: String, withReply reply: @escaping (String) -> Void)
    func readObservability(_ action: String, args: String, withReply reply: @escaping (String) -> Void)
    func noteObservability(_ event: UInt32, detail: UInt32, attempt: UInt32, gateway: String,
                           withReply reply: @escaping () -> Void)
    /// Proxies with Cisco off (DESIGN.md §69.20): whether the user wants
    /// the split's proxies to run when no connection owns them. The service
    /// starts or stops its proxy-only session to match, and hands over to a
    /// connection and back. Only sent to a matching service (3-second limit).
    /// Reply: running now, and why not when it should.
    func setProxyOnly(_ on: Bool, withReply reply: @escaping (Bool, String) -> Void)
    /// Managed proxy pre-save / settings check (spec/sing-box-proxy.md §3):
    /// starts a background probe in the service for a saved or candidate
    /// managed proxy line (`saved-managed <key>`, `trojan ...`, `hysteria2 ...`,
    /// `vless ...`, `anytls ...`, `ss2022 ...`, `tuic ...`, `vmess ...`) and
    /// returns a ticket immediately (0 + error on refusal). Only sent to
    /// an exactly matching service (3-second App-side timeout).
    func startProxyProbe(_ serverLine: String, rules: String, withReply reply: @escaping (UInt64, String) -> Void)
    /// Polls a probe ticket started by `startProxyProbe`: `(done, json)`.
    /// Only sent to an exactly matching service (3-second App-side timeout).
    func getProxyProbeResult(_ ticket: UInt64, withReply reply: @escaping (Bool, String) -> Void)
    /// Live connections (DESIGN.md §28.7): JSON [ConnectionRow].
    func getConnections(withReply reply: @escaping (String) -> Void)
    func setEgressProtection(_ json: String, withReply reply: @escaping (Bool) -> Void)
    func recheckEgressFailures(_ group: UInt32, withReply reply: @escaping (Bool) -> Void)
    func allowEgressCountry(_ country: String, group: UInt32, started: Double, evidence: String,
                            withReply reply: @escaping (Bool, [String]) -> Void)
    func getEgressStatus(withReply reply: @escaping (String) -> Void)
    /// Own connection: send the scheduled login retry now (an expired phone
    /// approval, §30.9). False when no retry is waiting.
    func retryLoginNow(withReply reply: @escaping (Bool) -> Void)
    /// Own connection (DESIGN.md §126): the gateway's extra question besides
    /// the password (e.g. a one-time code), in the gateway's own words.
    /// (false, "") when nothing waits. Only sent to a matching service
    /// (3-second App-side timeout).
    func getLoginChallenge(withReply reply: @escaping (Bool, String) -> Void)
    /// The user's answer to that question, written once to the waiting
    /// login and never stored. False when nothing waits or it could not be
    /// sent. Only sent to a matching service (3-second App-side timeout).
    func answerLoginChallenge(_ code: String, withReply reply: @escaping (Bool) -> Void)
    /// The service updates itself from the calling App's bundle (DESIGN.md
    /// §69.11). `authorization`: an AuthorizationExternalForm holding the
    /// ServiceUpdateRight the user just granted (Touch ID or password).
    /// The service checks that right with the system, then runs the same
    /// root bootstrap as the password path (snapshot, certificate pin,
    /// no older version) detached, and replies at once: true = started.
    /// Only called when the installed service declares it can (its
    /// launchd plist carries ALWAYSCONNECT_SERVICE_UPDATE).
    func updateService(_ authorization: Data, withReply reply: @escaping (Bool, String) -> Void)
    /// 断线保护 for the own connection (DESIGN.md §26.19): false = the
    /// engine loads no pf set and a drop gives the local network back
    /// while it retries. In force at once in a running session, else
    /// from the next connect. Reply: true.
    func setDropProtection(_ on: Bool, withReply reply: @escaping (Bool) -> Void)
    /// Why the network gate last let go on its own (DESIGN.md §25.2):
    /// "app-gone" (no App came back within the grace period after a
    /// crash), "reboot", "upgrade"; "" when it never did. at = seconds
    /// since 1970. The App tells the user once, at its next launch.
    func getLastRelease(withReply reply: @escaping (String, Double) -> Void)

    /// Asks for `namesUnanswered` on this connection (§134.5). An App that
    /// does not know that call never subscribes, and is never sent it.
    func watchNames(withReply reply: @escaping (Bool) -> Void)
}

/// Upgrade safety for the additive methods above (evaluateRule,
/// getStats, runLeakCheck, updateAllowNetworks, getSessionInfo,
/// getNetworkHeld, prepareRelay, getLastRelease,
/// setDirectDomains, setDirectRuleText, getSplitActivity, setDropProtection, getConnections, resolveGatewayIPv4):
/// the Helper is installed independently of the App, so a new App
/// may talk to an old Helper that never replies to them. The App
/// therefore wraps every call in a 3-second timeout and falls back
/// to a "Helper 版本过旧" message instead of hanging. The original
/// three methods (connect/disconnect/getStatus) are unchanged since
/// Phase 1 and need no such guard.

/// Helper -> App. Fire-and-forget pushes (no reply block): the Helper
/// reports every state change the moment it happens; the App never
/// polls.
@objc protocol AlwaysConnectHelperClientProtocol {
    func statusChanged(state: Int, detail: String)
    /// Several different names were asked for and not one was answered
    /// (§134.5): only to an App that called `watchNames`.
    func namesUnanswered()
}


/// The right the App asks the user for before the service updates itself
/// (§69.11): an Apple-defined admin right that is not password-only, so
/// the system dialog offers Touch ID; not shared, five minutes.
enum ServiceUpdateRight {
    static let name = "com.apple.auth.admin"
}

enum ProtectedLoginNotice {
    /// Written by the App (§175.5).
    static let serviceGone = "后台服务没有恢复运行，已停止重连。网络可能仍被拦截，可点「恢复网络」"
    static let preparationTimedOut = "查找 Cisco 服务器超时。网络已拦截，请恢复直连后重试。"
    static let preparationUnavailable = "网络已拦截。无法确认可用于查找网关的直连网络，请恢复直连后重试。"
    static let noTrustedAddress = "网络已拦截。暂无可信网关地址，请恢复直连后准备网关地址"
    static let preparingGateway = "首次连接正在查网关，当前仍直连"
    static let requestExpired = "连接请求已过期"
    static let physicalNetworkUnavailable = "物理网络不可用，网络已拦截，登录已暂停"
    static let waitingForPhysicalNetwork = "网络已拦截，等待物理网络就绪后自动连接"
    static let serviceSlowRetrying = "等待后台服务确认断线保护，稍后自动重试"
    static let serviceDidNotAnswer = "后台服务未能确认断线保护，已暂停登录。可在面板重试"
    static let previousSessionStopping = "正在断开上一次连接…"
    static let previousSessionDidNotStop = "上一次连接尚未断开，已停止登录。请稍后重试，或点「恢复网络」。"
}
