import Foundation

// The background service on the virtual clock (DESIGN §175.6). Its session is
// the real one: HelperDaemon+Handover.swift whole, the entry points of
// HelperDaemon.swift, the status snapshot, all driving the real Rust
// SessionHandover. Stand-ins are the engine process, the firewall, the
// certificate relay and XPC itself.

/// A serial queue: work waits its turn, and all of it while the queue is stuck.
final class DispatchQueue {
    enum Class { case userInitiated, utility }
    static let main = DispatchQueue(label: "main")
    static func global(qos: Class) -> DispatchQueue { main }
    init(label: String) {}
    /// The process is gone, and its queue with it.
    var dead = false
    var stuck = false {
        didSet {
            guard oldValue && !stuck else { return }
            let work = waiting
            waiting = []
            work.forEach { async(execute: $0) }
        }
    }
    private var waiting: [() -> Void] = []
    /// What waits holds on to its owner, and so to this queue.
    func drop() { waiting = [] }
    private func post(_ delay: Double, alive: @escaping () -> Bool = { true }, _ run: @escaping () -> Void) {
        World.after(delay, alive: alive) {
            if self.dead { return }
            if self.stuck { self.waiting.append(run) } else { run() }
        }
    }
    func async(execute run: @escaping () -> Void) { post(0, run) }
    func asyncAfter(deadline: DispatchTime, execute run: @escaping () -> Void) { post(deadline.seconds - World.now, run) }
    func asyncAfter(deadline: DispatchTime, execute work: DispatchWorkItem) {
        post(deadline.seconds - World.now, alive: { !work.isCancelled }) { work.perform() }
    }
}

// MARK: - Firewall

final class NetworkGuard {
    static var shared = NetworkGuard()
    enum Reason { static let user = "user", appGone = "app-gone", serviceStopped = "service-stopped" }
    enum Deadline { case none, open, timedOutBlocked }
    private(set) var held = false
    /// Holds let go; `mayRelease` in Run says whether they were allowed to.
    private(set) var releases = 0
    private var suppressed = false
    private var holders = 0
    private var ticket: UInt64 = 0
    private var deadline = Deadline.none
    var isHoldingLocked: Bool { held }
    var isBlockingOwnSnapshot: Bool { held }

    static func take(_ raw: UnsafeMutablePointer<CChar>?) -> String? { ControlWire.owned(raw) }
    static func take(_ text: String?) -> String? { text }
    func block() { if !suppressed { held = true } }
    func pass() { held = false }
    /// The service process died; what pf holds stays, its settings do not.
    func ownerDied(blocking: Bool) { suppressed = false; deadline = .none; if blocking { held = true } }
    /// The restore script.
    func reset() { held = false; deadline = .none }

    func enableDropProtection() { suppressed = false }
    func supersedeOwnHolders() {}
    func newOwnHolder() -> String { holders += 1; return "own:\(holders)" }
    func disableDropProtectionAndRelease(reason: String) -> Bool { release(holder: nil, reason: reason); suppressed = true; return true }
    func release(holder: String?, reason: String) {
        deadline = .none
        // A disconnect carried out long after it was sent (the queue was stuck) is no early release.
        let late = Service.shared.disconnectSent.map { World.now - $0 > 1 } ?? false
        if held { held = false; if !late { releases += 1 } }
    }
    func installLogin(holder: String, physical: String, gateways: [String], port: UInt16, verify: Bool) -> String? {
        suppressed = false
        held = true
        return nil
    }
    func armLoginDeadline(holder: String, physical: String, port: UInt16, deadline end: UInt64) -> UInt64 {
        ticket += 1
        let mine = ticket
        deadline = .open
        World.after(Double(end) / 1e9 - 1000 - World.now) {
            if self.ticket == mine, self.deadline == .open { self.deadline = .timedOutBlocked; self.held = true }
        }
        return mine
    }
    func finishLoginDeadline(_ id: UInt64, gateways: [String]) -> String? {
        guard id == ticket, deadline == .open else { return "登录已暂停" }
        deadline = .none
        held = true
        return nil
    }
    func loginDeadlineStatus(_ id: UInt64) -> Deadline { id == ticket ? deadline : .none }
}

// MARK: - The engine process

/// openconnect behind the relay: connects with the saved session or asks on
/// the phone, reconnects by itself while its relay works, and ends for good
/// with the reasons the real one has.
final class CLIOrchestrator {
    struct Config {
        var server, group, username, password: String
        var openconnectPath: String?
        var scriptPath: String
        var cookieStore: CookieStore
        var physicalIf: String
        var allowNetworks: [String]
        var maxAttempts: Int?
        var noRoutes: Bool
        var supportDir: URL?
        var debugChildOutput = false
        var relay: RelaySettings?
        var directDomainsText: String?
        var dropProtection = true
        var loginTarget: GatewayAddress?
        var loginGateways: [String] = []
        var egress: EgressProtection?
    }
    enum TerminalReason { case stoppedManual, authFailure, attemptsExhausted, componentMissing, approvalDeclined, serverDisconnected, credentialsRejected }
    static let defaultSupportDir = URL(fileURLWithPath: "/")
    static func localNetworkHeldSnapshot() -> Bool { NetworkGuard.shared.held }
    static func localNetworkHeldLocked() -> Bool { NetworkGuard.shared.held }
    static func restoreRoutesKeepingGuard(proxyOnlyActive: Bool) {}
    static func restoreLocalNetworkWithoutEngine(reason: String, proxyOnlyActive: Bool) {
        NetworkGuard.shared.release(holder: nil, reason: reason)
    }

    let config: Config
    var onState: ((SessionDriverClient.State, String) -> Void)?
    var onTerminal: ((TerminalReason) -> Void)?
    var episodeRetries = 0
    var lastError: String?
    var gatewayAddresses: [String] = []
    var wasAbandoned = false
    private var protects: Bool
    private var run = 0
    private(set) var phase = SessionDriverClient.State.disconnected
    private var wasUp = false
    private var service: Service { Service.shared }
    var login: String { "\(config.server)|\(config.username)" }
    /// Its way to the gateway: the relay it was started with.
    private var relay: CertificateRelay? { config.relay.flatMap { CertificateRelay.byPin[$0.serverPin] } }
    var works: Bool { relay?.works == true }

    /// When the App sent the connect it was started for.
    let sent = Service.shared.connectSent
    let number: Int
    init(config: Config) {
        self.config = config
        protects = config.dropProtection
        Service.shared.engines += 1
        number = Service.shared.engines
    }

    private func say(_ state: SessionDriverClient.State, _ text: String) { phase = state; onState?(state, text) }
    private func then(_ delay: Double, alive: Bool = true, _ next: @escaping () -> Void) {
        let mine = run
        World.after(delay, alive: { alive && mine == self.run }) { if mine == self.run { next() } }
    }
    func start() {
        if protects { NetworkGuard.shared.block() }
        say(.connecting, "spawning openconnect")
        then(0.1) { self.attempt(1) }
    }
    private func attempt(_ number: Int) {
        guard works, PhysicalNetwork.up else {
            if wasUp { say(.reconnecting, PhysicalNetwork.up ? "连接中断，正在重连" : "等待网络恢复") } else { say(.authenticating, "正在连接") }
            if let relay, PhysicalNetwork.up { relay.handshakeWasSilent() }
            // It never gives up by itself (core/src/session.rs), and counts as nobody:
            // without a relay that works this leads nowhere.
            then(4, alive: false) { self.attempt(number + 1) }
            return
        }
        say(wasUp ? .reconnecting : .authenticating, "")
        if service.savedSession == login { then(0.6) { self.up() }; return }
        service.logins += 1
        then(0.5) {
            if self.service.refusesPassword { if !self.service.hung { self.service.refusals += 1 }; self.end(.credentialsRejected, Service.refused); return }
            self.askOnPhone(1)
        }
    }
    private func askOnPhone(_ time: Int) {
        service.rings(self)
        say(.awaitingApproval, "awaiting approval")
        then(3) {
            guard self.service.declines else { self.up(); return }
            if time < 2 { self.askOnPhone(2) } else { self.end(.approvalDeclined, Service.declined) }
        }
    }
    private func up() {
        guard works, PhysicalNetwork.up else { attempt(1); return }
        relay?.carries()
        wasUp = true
        service.savedSession = login
        service.cached.insert(config.server)
        NetworkGuard.shared.pass()
        say(.connected, "")
    }
    func end(_ reason: TerminalReason, _ error: String) {
        run += 1
        if protects { NetworkGuard.shared.block() }
        lastError = error
        say(.disconnected, error)
        service.ending = (reason, sent)
        onTerminal?(reason)
    }
    /// The relay went, the gateway fell silent or the network did.
    func lost() {
        guard phase == .connected || phase == .awaitingApproval || phase == .authenticating else { return }
        run += 1
        then(phase == .connected ? 1 : 0.2) {
            if self.protects { NetworkGuard.shared.block() }
            self.attempt(1)
        }
    }
    func networkChanged() { if phase == .connected { if !PhysicalNetwork.up { lost() } } else if phase == .reconnecting { run += 1; then(1) { self.attempt(1) } } }
    func stop(keepSession: Bool = false, completion: (() -> Void)? = nil) {
        run += 1
        if keepSession { if protects { NetworkGuard.shared.block() } } else { service.savedSession = nil }
        phase = .disconnected
        // Up to five seconds; one that takes longer is killed by the session (§156).
        then([1.5, 0.5, 3, 5, 9][number % 5]) {
            self.onTerminal?(.stoppedManual)
            completion?()
        }
    }
    func killChild() { wasAbandoned = true; run += 1 }
    func processDied() { run += 1; onState = nil; onTerminal = nil }
    func updateDropProtection(_ on: Bool) {
        protects = on
        if on && phase != .connected && phase != .disconnected { NetworkGuard.shared.block() }
    }
    func updateEgress(_ json: String) {}
}

// MARK: - What the session needs around it

enum SessionDriverClient { enum State: Int { case disconnected, connecting, authenticating, awaitingApproval, connected, reconnecting } }
struct RelaySettings { let gatewayIp, serverPin: String }
struct CookieStore {
    static let defaultFileURL = URL(fileURLWithPath: "/session.json")
    let fileURL: URL
    func clear() { Service.shared.savedSession = nil }
}
enum VpncScript { static func install() throws -> String { "/script" } }
enum TestSeam { static let isActive = false }
struct ActiveLoginTracker {
    func begin(target: GatewayAddress?, gateways: [String], primaryPeer: String?, usedCache: Bool) {}
    func observe(state: SessionDriverClient.State, detail: String) {}
    func recordConnectedPeers(in dir: URL, connectedPeer: String?) {}
    func observeTerminal(_ reason: CLIOrchestrator.TerminalReason) {}
    func forgetUnreachableCachedPeer(in dir: URL) {}
}
enum LoginGatewayCache {
    /* PARSE CANDIDATE */
}
final class ProxyOnlySession { func updateEgress(_ json: String?) {} }
func isValidIPv4(_ text: String) -> Bool { text.split(separator: ".").count == 4 }
func ac_login_direct_interface() -> String? { PhysicalNetwork.current()?.interface }
func ac_managed_proxy_stop_all() {}
func ac_reroute_drop_protection_changed() {}
@_silgen_name("ac_handover_new") func ac_handover_new(_ dropProtection: UInt32, _ egressActive: UInt32) -> OpaquePointer?
@_silgen_name("ac_handover_free") func ac_handover_free(_ handle: OpaquePointer)
@_silgen_name("ac_handover_step")
func ac_handover_step(_ handle: OpaquePointer, _ eventJSON: UnsafePointer<CChar>) -> UnsafeMutablePointer<CChar>?

/// The daemon's session: its fields, and its own code below.
final class HelperSession {
    let queue = DispatchQueue(label: "session")
    let readLock = NSLock()
    var readSnapshot = ReadSnapshot()
    let handover = ac_handover_new(1, 0)!
    var handoverState = HandoverState()
    var handoverDispatching = false
    var handoverEventQueue: [[String: Any]] = []
    var enginesById: [UInt64: CLIOrchestrator] = [:]
    let passwordSalt: [UInt8] = [1]
    var nextConnectReq: UInt64 = 1
    var connectReplies: [UInt64: (Bool) -> Void] = [:]
    var pendingConnectPasswords: [UInt64: String] = [:]
    var enginePasswords: [UInt64: String] = [:]
    var lastHandoverPassword: String?
    var pendingStateReport: PendingStateReport?
    var pendingTerminalReport: PendingTerminalReport?
    var lastShutdownFinish: (keepSession: Bool, active: UInt64?, stopping: UInt64?)?
    var stopTimeout: TimeInterval = 5
    var engine: CLIOrchestrator? { handoverState.activeEngine.flatMap { enginesById[$0] } }
    var dropProtection: Bool { handoverState.dropProtection }
    var userReleased: Bool { handoverState.userReleased }
    var relay: RelaySettings?
    var directRuleText = ""
    var allowNetworks: [String] = []
    var requiresLoginPreparation = true
    var preparedLogin: (target: GatewayAddress, gateways: [String], physical: String, fromCache: Bool)?
    var loginTracker = ActiveLoginTracker()
    var pendingLogin: (ticket: UInt64, target: GatewayAddress, physical: String)?
    var egress = EgressProtection()
    var egressJSON = ""
    var lastStateCode = 0 { didSet { publishReadSnapshot() } }
    var terminalDetail: String?
    var stoppedHoldingDetail: String?
    var lastDetail = "" { didSet { publishReadSnapshot() } }
    var lastReasonCode = 0 { didSet { publishReadSnapshot() } }
    var lastRetryCount = 0 { didSet { publishReadSnapshot() } }
    var proxyOnlyWanted = false
    var proxyOnly: ProxyOnlySession?
    func stopProxyOnly(handover: Bool = false) {}
    func reconcileProxyOnly() {}
    static func log(_ line: String) {}
    static func trimLog() {}
    deinit { ac_handover_free(handover) }

    func push(state: Int, detail: String) { Service.shared.tell(state, detail, from: self) }
    /// HelperDaemon.addClient: whoever connects is told the current state.
    func addClient() { queue.async { self.push(state: self.lastStateCode, detail: self.lastDetail) } }
    func loginAddresses(for target: GatewayAddress, candidate: String = "") -> [String] {
        let extras = candidate.split(separator: ",").map(String.init)
        return extras + (Service.shared.cached.contains(target.host) ? ["192.0.2.7", "192.0.2.8"].filter { !extras.contains($0) } : [])
    }
    func savedGatewayReadiness(_ target: GatewayAddress) -> Int { Service.shared.cached.contains(target.host) ? 1 : 0 }
    func prepareRelay(gatewayIp: String, serverPin: String, withReply reply: @escaping (String) -> Void) {
        queue.async {
            self.relay = gatewayIp.isEmpty ? nil : RelaySettings(gatewayIp: gatewayIp, serverPin: serverPin)
            reply(gatewayIp.isEmpty ? "" : "pem")
        }
    }

    /* SESSION */
}

/// XPC and launchd: messages reach the running process, or wait until it runs.
final class Service {
    static var shared = Service()
    static let refused = "用户名或密码错误", declined = "手机确认没有通过"
    var client: HelperClient!
    private(set) var session = HelperSession()
    private(set) var up = true
    private(set) var epoch = 0
    /// Another process each time.
    var processIdentifier: Int32 { Int32(100 + epoch) }
    /// Unloaded: its connections are dead for good, messages fail at once.
    private var unloaded = false
    private(set) var upSince = 0.0
    /// The first message since it is well: before, the App cannot know better.
    private(set) var heardSince: Double?
    var latency = 0.02
    /// Survives a restart: the session cookie, the gateways it knows.
    var savedSession: String?
    var cached: Set<String> = ["vpn-a.example", "vpn-b.example"]
    var refusesPassword = false, declines = false
    var phones = 0, logins = 0, refusals = 0
    /// Engines that rang; one rings again by itself after a network change.
    var ringing: Set<Int> = [], engines = 0
    /// When the App was told that a login had ended for good. A connect it
    /// sends after that must not ring the phone, unless the user acted.
    private var overSince: Double?
    private(set) var rangAgain = false
    fileprivate var connectSent = 0.0
    var lastAct = 0.0 { didSet { firstConnect = nil } }
    var userActed = false { didSet { if userActed { overSince = nil; lastUserAct = World.now; userActed = false } } }
    var problem: String?
    var asked: [(at: Double, what: String)] = []
    private var firstConnect: Double?
    private var attached = true
    private var errors: [() -> Void] = []
    private var queued: [() -> Void] = []

    var guards: NetworkGuard { NetworkGuard.shared }
    var held: Bool { guards.held }
    var state: Int { session.lastStateCode }
    var engine: CLIOrchestrator? { session.engine }
    var engineWorks: Bool { engine?.works == true }
    var connectedTo: String? { engine?.phase == .connected ? engine?.config.server : nil }
    /// The whole process answers nothing (stopped, or starved).
    var frozen = false {
        didSet {
            session.queue.stuck = frozen || queueStuck
            if frozen { heardSince = nil } else if oldValue && up { deliverQueued() }
        }
    }
    /// Only the session's queue is busy; the status reads do not use it.
    var queueStuck = false { didSet { session.queue.stuck = frozen || queueStuck } }
    var hung: Bool { frozen || queueStuck }

    var ending: (reason: CLIOrchestrator.TerminalReason, sent: Double)?
    private var lastUserAct = 0.0
    /// Told to the App; a new relay it was already bringing may go on, unless the user said no on the phone.
    private func over(_ detail: String) {
        guard let (reason, sent) = ending, !detail.isEmpty, phones > 0 else { return }
        ending = nil
        guard sent >= lastUserAct else { return }  // The user has asked for something else since.
        if reason == .approvalDeclined || client.loginSettled { overSince = World.now }
    }
    func rings(_ engine: CLIOrchestrator) {
        phones += 1
        ringing.insert(engine.number)
        if let over = overSince, engine.sent > over { rangAgain = true }
    }

    // Messages.
    func open(newConnection: Bool, _ onError: (() -> Void)?, _ body: (Service) -> Void) {
        if newConnection { attached = false }
        if unloaded {
            // Nobody has this name: every connection made to it ends at once.
            World.after(0) {
                onError?()
                guard self.unloaded, self.client.connection != nil else { return }
                self.client.connection = nil
                self.client.helperTransportLost(invalidated: true)
            }
            return
        }
        if let onError { errors.append(onError) }
        if errors.count > 64 { errors.removeFirst(32) }
        if up { attach(); if !frozen && heardSince == nil { heardSince = World.now } }
        body(self)
    }
    private func attach() {
        guard !attached else { return }
        attached = true
        session.addClient()
    }
    private func send(_ what: String? = nil, _ run: @escaping (HelperSession) -> Void) {
        if let what { asked.append((World.now, what)) }
        let deliver = { [self] in
            let mine = epoch
            World.after(latency) { if mine == self.epoch && self.up { self.frozen ? self.queued.append { run(self.session) } : run(self.session) } }
        }
        if up && !frozen { deliver() } else { queued.append(deliver) }
    }
    private func deliverQueued() {
        let waiting = queued
        queued = []
        waiting.forEach { $0() }
    }
    private func back(_ reply: @escaping () -> Void) {
        let mine = epoch
        World.after(latency) { if mine == self.epoch { reply() } }
    }
    func tell(_ state: Int, _ detail: String, from sender: HelperSession) {
        back {
            guard sender === self.session else { return }
            self.client.statusChanged(state: state, detail: detail)
            if state == 0 { World.after(0) { self.over(detail) } }
        }
    }

    /// Lets go of everything that leads back here, so that one ordering's
    /// service, App and engines are gone before the next.
    func takeApart() {
        client = nil
        errors = []
        queued = []
        session.queue.drop()
        session.connectReplies = [:]
        session.enginesById.values.forEach { $0.processDied() }
    }

    // The process.
    /// It dies. launchd starts it again after `seconds`; nil: not before `start()`.
    func crash(startsAfter seconds: Double? = 1.5, unloads: Bool = false) {
        guard up else { return }
        unloaded = unloads
        epoch += 1
        up = false
        heardSince = nil
        session.queue.dead = true
        session.queue.drop()
        guards.ownerDied(blocking: session.dropProtection && session.engine != nil)
        session.enginesById.values.forEach { $0.processDied() }
        session = HelperSession()
        frozen = false; queueStuck = false; attached = false; queued = []; firstConnect = nil
        let lost = errors
        errors = []
        lost.forEach { World.after(0, $0) }
        // An interruption keeps the connection: the next message starts the service.
        World.after(0) {
            if unloads { self.client.connection = nil }
            self.client.helperTransportLost(invalidated: unloads)
        }
        let mine = epoch
        if let seconds { World.after(seconds, alive: { false }) { if mine == self.epoch { self.start() } } }
    }
    func start() {
        guard !up else { return }
        up = true
        unloaded = false
        upSince = World.now
        guard !queued.isEmpty else { return }
        attach()
        deliverQueued()
    }
    /// What 恢复网络 leaves behind.
    func reinstall() { crash(); guards.reset(); savedSession = nil }
    func network(_ on: Bool) {
        PhysicalNetwork.up = on
        client.protectedLoginPathChanged()
        client.networkFacts.networkChanged()
        engine?.networkChanged()
    }
    func relayStopped(_ relay: CertificateRelay) { if engine?.config.relay?.serverPin == relay.pin { engine?.lost() } }
    /// The gateway's address stops answering; the App's relay notices.
    func gatewayWentSilent() {
        guard let relay = client.relay, relay.works, engine?.config.relay?.serverPin == relay.pin else { return }
        relay.gatewaySilent = true
        engine?.lost()
        World.after(0.3) { (0..<3).forEach { _ in relay.handshakeWasSilent() } }
    }

    // The protocol, as far as the login uses it.
    func requestProtectedLogin(_ server: String, candidate: String, rejected: Bool, allowPreparation: Bool, deadline: UInt64,
                               withReply reply: @escaping (UInt64, Bool, [String], String) -> Void) {
        send("hold") { $0.requestProtectedLogin(server, candidate: candidate, rejected: rejected, allowPreparation: allowPreparation,
                                                deadline: deadline) { a, b, c, d in self.back { reply(a, b, c, d) } } }
    }
    func finishProtectedLogin(_ id: UInt64, candidate: String, withReply reply: @escaping (Bool, [String], String) -> Void) {
        send { $0.finishProtectedLogin(id, candidate: candidate) { a, b, c in self.back { reply(a, b, c) } } }
    }
    func connect(server: String, group: String, username: String, password: String, withReply reply: @escaping (Bool) -> Void) {
        // One relay, one connect: another before the answer throws the first away.
        if let first = firstConnect, World.now - first < 12, World.now - lastAct > 0.5 { problem = "a second connect before the first one was answered" }
        firstConnect = World.now
        let mine = World.now
        send("connect") { self.connectSent = mine; $0.connect(server: server, group: group, username: username, password: password) { ok in
            self.back { if self.firstConnect == mine { self.firstConnect = nil }; reply(ok) }
        } }
    }
    func prepareRelay(gatewayIp: String, serverPin: String, withReply reply: @escaping (String) -> Void) {
        send { $0.prepareRelay(gatewayIp: gatewayIp, serverPin: serverPin) { a in self.back { reply(a) } } }
    }
    private(set) var disconnectSent: Double?
    func disconnect(_ reply: @escaping () -> Void) { disconnectSent = World.now; send("disconnect") { $0.disconnect { self.back(reply) } } }
    func setDropProtection(_ on: Bool, withReply reply: @escaping (Bool) -> Void) {
        send("protection") { $0.setDropProtection(on) { a in self.back { reply(a) } } }
    }
    func getStatus(_ reply: @escaping (Int, String) -> Void) { send("status") { $0.getStatus { a, b in self.back { reply(a, b) } } } }
    func getNetworkHeld(withReply reply: @escaping (Bool) -> Void) { send { $0.getNetworkHeld { a in self.back { reply(a) } } } }
    func getOwnProtectionHeld(withReply reply: @escaping (Bool) -> Void) { send { $0.getOwnProtectionHeld { a in self.back { reply(a) } } } }
    func getSessionInfo(_ reply: @escaping (Int, Int) -> Void) { send { $0.getSessionInfo { a, b in self.back { reply(a, b) } } } }
    func getLoginGatewayReadiness(_ server: String, withReply reply: @escaping (Int) -> Void) {
        send { $0.getLoginGatewayReadiness(server) { a in self.back { reply(a) } } }
    }
    func forgetLoginGatewayAddress(_ server: String, address: String, withReply reply: @escaping (Bool) -> Void) { send { _ in self.back { reply(true) } } }
}
typealias AlwaysConnectHelperProtocol = Service
