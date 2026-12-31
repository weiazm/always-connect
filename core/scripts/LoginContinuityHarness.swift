import Foundation

// The App's login code (pasted in below from Sources/App) on a virtual clock:
// every timer, queue hop and XPC answer is an event of `World`, so a minute
// passes in microseconds and any two or three actions can be put any distance
// apart. The background service, the relay and the keychain are stand-ins.

final class World {
    static var now = 0.0
    private static var events: [(at: Double, order: Int, alive: () -> Bool, run: () -> Void)] = []
    private static var order = 0
    /// Something of the login's own is still to come: a timer nobody cancelled, an answer.
    static var pending: Bool { events.contains { $0.alive() } }
    static func reset() { now = 0; events = []; order = 0 }
    static func after(_ seconds: Double, alive: @escaping () -> Bool = { true }, _ run: @escaping () -> Void) {
        order += 1
        events.append((now + max(0, seconds), order, alive, run))
    }
    static func pass(_ seconds: Double) {
        let end = now + seconds
        while let next = events.indices.min(by: { (events[$0].at, events[$0].order) < (events[$1].at, events[$1].order) }),
              events[next].at <= end {
            let event = events.remove(at: next)
            now = max(now, event.at)
            event.run()
        }
        now = end
    }
}
struct DispatchTime: Comparable {
    var seconds: Double
    var uptimeNanoseconds: UInt64 { UInt64((seconds + 1000) * 1e9) }
    static func now() -> DispatchTime { DispatchTime(seconds: World.now) }
    static func < (a: Self, b: Self) -> Bool { a.seconds < b.seconds }
    static func + (a: Self, b: Double) -> Self { Self(seconds: a.seconds + b) }
    static func + (a: Self, b: DispatchTimeInterval) -> Self {
        switch b {
        case .seconds(let n): return a + Double(n)
        case .milliseconds(let n): return a + Double(n) / 1000
        default: return a
        }
    }
}
struct Date: Comparable {
    var seconds = World.now
    static let distantPast = Date(seconds: -1e9)
    static func < (a: Self, b: Self) -> Bool { a.seconds < b.seconds }
    func addingTimeInterval(_ s: Double) -> Date { Date(seconds: seconds + s) }
    func timeIntervalSince(_ other: Date) -> Double { seconds - other.seconds }
}
final class DispatchWorkItem {
    private let block: () -> Void
    private(set) var isCancelled = false
    init(block: @escaping () -> Void) { self.block = block }
    func cancel() { isCancelled = true }
    func perform() { if !isCancelled { block() } }
}
struct DispatchQueue {
    enum Class { case userInitiated, utility }
    static let main = DispatchQueue()
    static func global(qos: Class) -> DispatchQueue { main }
    func async(execute run: @escaping () -> Void) { World.after(0, run) }
    func asyncAfter(deadline: DispatchTime, execute run: @escaping () -> Void) { World.after(deadline.seconds - World.now, run) }
    func asyncAfter(deadline: DispatchTime, execute work: DispatchWorkItem) {
        World.after(deadline.seconds - World.now, alive: { !work.isCancelled }) { work.perform() }
    }
}
final class Timer {
    static func scheduledTimer(withTimeInterval: Double, repeats: Bool, block: @escaping (Timer) -> Void) -> Timer { Timer() }
    func invalidate() {}
}

// MARK: - Settings and system stand-ins

struct AppRole { static let isSettings = false }
enum RelayLog { static var lines: [String] = []; static func write(_ line: String) { lines.append(String(format: "%.2f ", World.now) + line) } }
final class SettingsLink { static let shared = SettingsLink(); func send(_ action: String) {} }
struct EgressProtection { var enabled = false; var isActive: Bool { enabled } }
struct AppSettings {
    var onDemandEnabled: Bool? = true
    var onDemandRules: [OnDemandRule]?
    var isDropProtectionOn = true
    var clientCertificate: String?
    var activeProxyRoutes: [String] = []
    var proxiesPaused = false
    var egressProtection: EgressProtection?
    var effectiveAllowNetworks: [String] = []
}
struct Profile { var server = "vpn-a.example"; var group = ""; var autoConnectOnLaunch = false }
enum ProfileStore {
    static var settings = AppSettings()
    static var profile = Profile()
    static var username: String? = "user-1"
    static func loadAppSettings() -> AppSettings { settings }
    static func saveAppSettings(_ value: AppSettings, updatingEgress: Bool = false) { settings = value }
    static func loadProfile() -> Profile { profile }
    static func saveProfile(_ value: Profile) { profile = value }
    static func loadUsername() -> String? { username }
    static func loadAuthRefused() -> Bool { false }
    static func saveAuthRefused(_ on: Bool) {}
}
enum HelperInstaller {
    static var installedHelperMatchesBundle = true
    static var installedHelperOutdated: Bool { !installedHelperMatchesBundle }
    static func invalidateMatchCache() {}
}
enum CiscoProfiles { static func resolve(_ name: String) -> String { name } }
struct GatewayAddress: Equatable {
    let host: String
    init?(_ server: String) { host = server }
}
enum GatewayMemory {
    static func load(_ host: String) -> (last: String?, addresses: [String]) { (nil, ["192.0.2.7", "192.0.2.8"]) }
    static func save(_ host: String, last: String?, addresses: [String]) {}
    static func forget(_ host: String, address: String) {}
}
enum PhysicalNetwork { static var up = true; static func current() -> String? { up ? "en0" : nil } }
func ac_login_direct_route() -> Bool { true }
enum Observability {
    enum Event { case loginPreparationFailed, relayReady, disconnected, xpcDisconnected, certificateRejected }
    enum Detail { case none, onDemand, credentialUnavailable, relayUnavailable, serviceUnavailable }
    static func record(_ event: Event, _ detail: Detail = .none) {}
}
@_silgen_name("ac_control_status_label")
func ac_control_status_label(_ kind: UnsafePointer<CChar>, _ detail: UnsafePointer<CChar>) -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_string_free") func ac_string_free(_ text: UnsafeMutablePointer<CChar>)
enum ControlWire {
    static func owned(_ raw: UnsafeMutablePointer<CChar>?) -> String? {
        guard let raw else { return nil }
        defer { ac_string_free(raw) }
        return String(cString: raw)
    }
}
enum ApprovalPromptTracker {
    enum Signal { case challenge, gatewayReply, configuring }
    static let challengeDetail = "网关要求输入验证码", challengeAnswered = "已提交验证码"
    static func ownLoginSignal(_ detail: String) -> Signal? { nil }
    static func stoppedLogin(_ detail: String) -> String? { detail == Service.refused ? detail : nil }
}
enum StatusLook { static let certificateHeadline = "公司网关证书校验失败" }
final class Notifier {
    static let shared = Notifier()
    func handleTransition(from: HelperClient.State, to: HelperClient.State, blocking: Bool) {}
    func notifyTerminal(reasonCode: Int, detail: String) {}
    func notifyGatewayCertificateFailure() {}
    func remindHeld() {}
}
final class GeoUpdater { static let shared = GeoUpdater(); func checkIfDue(networkReady: Bool) {} }
final class ProxyHealth { static let shared = ProxyHealth(); func invalidate() {} }
final class CertificateRelay {
    let host = "vpn"
    var activeCertificateIdentity: String?
    private(set) var stopped = false
    /// The engine reaches the gateway through this and nothing else.
    var works: Bool { !stopped && !gatewaySilent }
    var gatewaySilent = false
    func stop() {
        guard !stopped else { return }
        stopped = true
        Service.shared.relayWent(self)
    }
    static func expiredDetailAfterGatewayRefusal(choice: String?) -> String? { nil }
}
enum CertificateMemory { static func remember(_ host: String, identity: String) {} }
struct DropRecord { var retries: Int? }
final class DropTracker {
    func noteUserStop() {}
    func handle(_ event: Int, previous: Int, engine: String, retries: Int) -> DropRecord? { nil }
}
struct NetworkFacts {
    var networkChanged: () -> Void = {}
    var interface: String?
    func watch(enabled: Bool) {}
    static var ssid = "Home"
    func collect(path: Int, needsSSID: Bool) -> OnDemandFacts { OnDemandFacts(network: "wifi", ssid: Self.ssid) }
}
final class OnDemandNetworkProbe {
    func run(_ probe: OnDemandProbe, interface: String?, servers: [String], done: @escaping (Bool) -> Void) { done(false) }
    func cancel() {}
}
/// Looks a gateway up over the direct network in 0.3 s.
final class LoginGatewayPreparation {
    enum Status { case idle, preparing, ready, unavailable, certificateRejected, timedOut, dnsFailed }
    static let directLoginBudget: DispatchTimeInterval = .seconds(10)
    private var phase = Status.idle
    private var run = 0
    private var done: (() -> Void)?
    func status(for target: GatewayAddress) -> Status { phase }
    func confirmDirect() {}
    func prepareWhileDirect(_ target: GatewayAddress, deadline: DispatchTime = .now() + 5, joinOnly: Bool = false,
                            directLogin: Bool = false, completion: @escaping () -> Void) -> Status {
        if joinOnly && phase != .preparing { return phase }
        if phase == .ready { return .ready }
        done = completion
        guard phase != .preparing else { return phase }
        phase = .preparing
        run += 1
        let mine = run
        World.after(0.3) {
            guard mine == self.run else { return }
            self.phase = PhysicalNetwork.up && !Service.shared.held ? .ready : .unavailable
            let finish = self.done
            self.done = nil
            finish?()
        }
        return phase
    }
    func takeLandingForIntent(_ target: GatewayAddress?) -> (address: String?, addresses: [String], server: String?, certificateRejected: Bool, redirected: Bool) {
        let address = phase == .ready ? "192.0.2.7" : nil
        cancel()
        return (address, address.map { [$0] } ?? [], nil, false, false)
    }
    func cancel() { phase = .idle; done = nil; run += 1 }
}

// MARK: - The background service

/// What the service and its engine do, as far as the App can tell: the login
/// firewall with its 2.5 s ticket, a phone confirmation per new login, a
/// session kept across drops and restarts, 1.5 s to stop an engine.
final class Service {
    static var shared = Service()
    static let refused = "用户名或密码错误"
    var client: HelperClient!
    var up = true
    private(set) var epoch = 0
    var state = 0, detail = "", held = false, reason = 0, protects = true
    var latency = 0.05
    private var ticket: UInt64 = 0
    private var ticketOpen = false
    private(set) var engine: String?
    private var run = 0
    private var stopping = false
    private var saved: String?
    var cached: Set<String> = ["vpn-a.example", "vpn-b.example"]
    var refusesPassword = false
    /// Counted: confirmations on the phone, logins at the gateway, holds let go.
    var phones = 0, logins = 0, refusals = 0, releases = 0
    private var errors: [() -> Void] = []
    /// Sent while the service was starting: launchd delivers them once it runs.
    private var queued: [() -> Void] = []
    private var attached = true
    private var relay: CertificateRelay?
    private(set) var upSince = 0.0
    /// The first answer since it is well: before, the App cannot know better.
    private(set) var heardSince: Double?
    /// When the App asked for what: a waiting login must ask less and less often.
    var asked: [(at: Double, what: String)] = []
    var engineWorks: Bool { engine != nil && relay?.works == true }
    var connectedTo: String? { state == 4 ? engine?.components(separatedBy: "|")[0] : nil }

    func open(newConnection: Bool, _ onError: (() -> Void)?, _ body: (Service) -> Void) {
        if newConnection { attached = false }
        if let onError { errors.append(onError) }
        if errors.count > 64 { errors.removeFirst(32) }
        if up { attach() }
        if up && !hung && heardSince == nil { heardSince = World.now }
        body(self)
    }
    /// HelperDaemon.addClient: whoever connects is told the current state.
    private func attach() {
        guard !attached else { return }
        attached = true
        push(state, detail)
    }
    private func work(_ delay: Double? = nil, _ run: @escaping () -> Void) {
        let mine = epoch
        World.after(delay ?? latency) { if mine == self.epoch && self.up { run() } }
    }
    fileprivate func answer(_ what: String? = nil, _ run: @escaping () -> Void) {
        if let what { asked.append((World.now, what)) }
        if up && !hung {
            work(nil, run)
        } else { queued.append(run) }
    }
    /// Alive, but answers nothing: requests pile up and are carried out later.
    var hung = false {
        didSet {
            if hung { heardSince = nil }
            guard oldValue && !hung && up else { return }
            let waiting = queued
            queued = []
            waiting.forEach { work(nil, $0) }
        }
    }
    /// A disconnect carried out late, after the service had hung, is not counted.
    private func release(late: Bool = false) { if held { held = false; if !late { releases += 1 } } }
    private func push(_ code: Int, _ text: String = "") {
        state = code
        detail = text
        let mine = epoch
        let tell = { if mine == self.epoch { self.client.statusChanged(state: code, detail: text) } }
        // One serial queue does it all: a service that hangs reports nothing either.
        if hung { queued.append(tell) } else { World.after(0.01, tell) }
    }
    /// The process dies. launchd starts it again after `seconds`; nil: not before `start()`.
    func crash(startsAfter seconds: Double? = 1.5) {
        guard up else { return }
        epoch += 1
        up = false
        heardSince = nil
        run += 1
        held = held || (protects && engine != nil)
        engine = nil; relay = nil; stopping = false; ticketOpen = false; attached = false; hung = false; queued = []
        state = 0; detail = ""; reason = 0
        let lost = errors
        errors = []
        lost.forEach { World.after(0, $0) }
        // An interruption keeps the connection: the next message starts the service.
        World.after(0) { self.client.helperTransportLost(invalidated: false) }
        let mine = epoch
        if let seconds { World.after(seconds, alive: { false }) { if mine == self.epoch { self.start() } } }
    }
    func start() {
        guard !up else { return }
        up = true
        upSince = World.now
        let waiting = queued
        queued = []
        guard !waiting.isEmpty else { return }
        attach()
        waiting.forEach { run in work(nil, run) }
    }
    func relayWent(_ gone: CertificateRelay) {
        guard relay === gone, engine != nil, state == 4 else { return }
        run += 1
        let mine = run
        work(1) { if mine == self.run { self.held = self.protects; self.push(5, "连接中断，正在重连") } }
    }
    /// The session drops and the gateway's address stays silent: the engine
    /// cannot come back through this relay.
    func gatewayWentSilent() {
        guard let relay, relay.works, engine != nil else { return }
        relay.gatewaySilent = true
        run += 1
        held = held || protects
        push(5, "连接中断，正在重连")
        World.after(0.3) {
            guard self.client.relay === relay else { return }
            self.client.gatewayUnreachable("192.0.2.7", host: "vpn", generation: self.client.relayGeneration)
        }
    }
    /// What 恢复网络 leaves behind.
    func reinstall() { crash(); held = false; saved = nil }
    func network(_ on: Bool) {
        PhysicalNetwork.up = on
        client.protectedLoginPathChanged()
        client.networkFacts.networkChanged()
        guard engine != nil, state == 4 || state == 5 else { return }
        if on { resumeEngine() } else { run += 1; held = protects; push(5, "等待网络恢复") }
    }
    private func resumeEngine() {
        run += 1
        let mine = run
        work(1) { if mine == self.run && self.engineWorks { self.finishLogin() } }
    }
    private func finishLogin() {
        held = false
        saved = engine
        cached.insert(engine!.components(separatedBy: "|")[0])
        push(4)
    }
    private func start(_ login: String) {
        run += 1
        let mine = run
        if engine != nil { held = held || protects }
        engine = login
        relay = client.relay
        reason = 0
        push(1)
        let step: (Double, @escaping () -> Void) -> Void = { delay, next in self.work(delay) { if mine == self.run && self.engineWorks { next() } } }
        func login2() {
            guard PhysicalNetwork.up else { step(1, login2); return }
            push(2)
            logins += 1
            if saved == login { step(0.6) { self.finishLogin() }; return }
            step(0.5) {
                if self.refusesPassword {
                    self.engine = nil
                    self.reason = 7
                    if !self.hung { self.refusals += 1 }  // Else nobody hears of it.
                    self.push(0, Service.refused)
                    return
                }
                self.phones += 1
                self.push(3)
                step(3) { self.finishLogin() }
            }
        }
        step(stopping ? 1.6 : 0.2, login2)
    }

    // The protocol, as far as the login uses it.
    func requestProtectedLogin(_ server: String, candidate: String, rejected: Bool, allowPreparation: Bool, deadline: UInt64,
                               withReply reply: @escaping (UInt64, Bool, [String], String) -> Void) {
        answer("hold") {
            guard DispatchTime.now().uptimeNanoseconds < deadline else { reply(0, false, [], ProtectedLoginNotice.requestExpired); return }
            let known = self.cached.contains(server) || !candidate.isEmpty
            if allowPreparation && !known && self.stopping && !self.held { reply(0, false, [], ProtectedLoginNotice.previousSessionStopping); return }
            guard PhysicalNetwork.up else { self.held = true; reply(0, false, [], ProtectedLoginNotice.physicalNetworkUnavailable); return }
            if known { self.held = true; reply(0, true, ["192.0.2.7"], ""); return }
            guard allowPreparation, !self.held, !self.ticketOpen, self.engine == nil else {
                self.held = true
                reply(0, false, [], ProtectedLoginNotice.noTrustedAddress)
                return
            }
            self.ticket += 1
            self.ticketOpen = true
            let mine = self.ticket
            self.work(2.5) { if self.ticketOpen && self.ticket == mine { self.ticketOpen = false; self.held = true } }
            reply(mine, false, [], "")
        }
    }
    func finishProtectedLogin(_ id: UInt64, candidate: String, withReply reply: @escaping (Bool, [String], String) -> Void) {
        answer {
            guard self.ticketOpen, id == self.ticket else { reply(false, [], ProtectedLoginNotice.requestExpired); return }
            self.ticketOpen = false
            self.held = true
            reply(!candidate.isEmpty, candidate.isEmpty ? [] : [candidate], candidate.isEmpty ? ProtectedLoginNotice.noTrustedAddress : "")
        }
    }
    func connect(server: String, group: String, username: String, password: String, withReply reply: @escaping (Bool) -> Void) {
        answer("connect") {
            let login = "\(server)|\(username)"
            if self.engine != login || self.relay !== self.client.relay { self.start(login) }
            reply(true)
        }
    }
    func disconnect(_ reply: @escaping () -> Void) {
        let sent = World.now
        answer {
            self.release(late: World.now - sent > 1)
            self.ticketOpen = false
            self.saved = nil
            if self.engine != nil {
                self.run += 1
                self.engine = nil
                self.stopping = true
                self.push(0, "正在断开…")
                self.work(1.5) {
                    self.stopping = false
                    if self.engine == nil { self.reason = 1; self.push(0) }
                }
            }
            reply()
        }
    }
    func setDropProtection(_ on: Bool, withReply reply: @escaping (Bool) -> Void) {
        answer("protection") {
            self.protects = on
            if on { if self.state == 5 { self.held = true } } else { self.release(); self.ticketOpen = false }
            reply(true)
        }
    }
    func getStatus(_ reply: @escaping (Int, String) -> Void) { answer { reply(self.state, self.detail) } }
    func getNetworkHeld(withReply reply: @escaping (Bool) -> Void) { answer { reply(self.held) } }
    func getOwnProtectionHeld(withReply reply: @escaping (Bool) -> Void) { answer { reply(self.held) } }
    func getSessionInfo(_ reply: @escaping (Int, Int) -> Void) { answer { reply(self.reason, 0) } }
    func getLoginGatewayReadiness(_ server: String, withReply reply: @escaping (Int) -> Void) {
        answer { reply(self.cached.contains(server) ? 1 : 0) }
    }
}
extension Service {
    func forgetLoginGatewayAddress(_ server: String, address: String, withReply reply: @escaping (Bool) -> Void) { answer { reply(true) } }
}
typealias AlwaysConnectHelperProtocol = Service

/* TYPES */

// MARK: - The App

final class HelperClient {
    enum State: Int { case disconnected, connecting, authenticating, awaitingApproval, connected, reconnecting }
    static var shared = HelperClient()
    struct Changes { func send() {} }
    let objectWillChange = Changes()
    var state = State.disconnected, detail = "", lastError: String?, autoStopNotice: String?
    var activeExpiredCertificateNotice: String?
    var gatewayTrustFailed = false, rejectedLoginHeld = false, relayIncident: UInt64 = 0
    var revalidatedRelayPin: String?, pendingRecovery: UInt64?
    var showsConnected: Bool { state == .connected && !gatewayTrustFailed }
    var loginProtectionNotice: String?
    var networkHeld = false, pfConfirmed = true, pfWarning: String?, oldStateNotice: String?
    var preparingEngine = false { didSet { if !preparingEngine { activePreparationKey = nil } } }
    var activePreparationKey: String?
    var loginIntentActive = false, loginSettled = false, loginSession: UInt64 = 0, loginAllowsLookup = false, loginAnswerDue = false
    var loginStart = ProtectedLoginStart.automatic, loginStartUnfinished = false, loginLookupEnds = DispatchTime.now(), sessionLostWithService = false
    var sessionStopExpected = false, loginReachedEngine = false, sessionRestarting = false, serverSwitchDeferred = false, engineAccepted = false
    var pendingProtectedStart: UInt64?
    let protectedLoginRetry = ProtectedLoginRetryMachine()
    var protectedLoginRetryTimer: DispatchWorkItem?
    let serviceSync = ServiceSyncMachine()
    var serviceSyncWorkItem: DispatchWorkItem?, serviceSyncInFlight = false
    var wakeProtectedLoginForNetwork: (() -> Void)?, wakeProtectedLoginForPreviousStop: (() -> Void)?
    var protectedLoginRetryPending: Bool { protectedLoginRetry.pending }
    let loginWatch = OnDemandMachine("login_watch")
    var loginWatchRetrying = false, loginStepFailure: String?
    var endingApp = false, resettingNetwork = false
    var helperAvailable = true, helperConnectionRefused = false, helperUnavailableReason: String?, helperUnresponsive = false
    var helperIgnoresDropSetting = false, terminalReasonCode = 0, dropRetryCount = 0
    let dropTracker = DropTracker()
    var recordAwaitingTerminal: (Int, Int)?
    var connectedSince: Date?, approvalSince = Date(), sessionProven = false
    var loginChallengePending = false, awaitingCertificatePermission = false
    var onDemandPaused = false, onDemandRuleName: String?, authRefused = false
    let onDemand = OnDemandController(), onDemandDisconnect = OnDemandDisconnect(), sessions = SessionTickets()
    var onDemandProbe: OnDemandNetworkProbe?, onDemandDebounce: DispatchWorkItem?, onDemandPathReady = true
    var pendingOnDemandFacts: (Bool, (OnDemandFacts) -> Void)?
    struct Path { var currentPath = 0 }
    let pathMonitor = Path()
    var networkFacts = NetworkFacts()
    let loginPreparation = LoginGatewayPreparation()
    var loginPreparationRequest: UInt64 = 0, loginPreparationForConnection: UInt64?
    var loginPreparationTarget: GatewayAddress?, loginPreparationProfileName: String?
    var loginGatewayReadiness = LoginGatewayReadiness.idle, reachedGateway = ReachedGateway()
    var awaitingRestartRecovery = false, restartRecoveryPending = false, restartRecoveryAsking = false, dropProtectionUntold = false, unansweredRelay: CertificateRelay?, engineCutOff = false, keychainRefused = false, serviceGivenUp = false, serviceMissed = false, restartRecoveryGeneration = 0, stopUnconfirmed = false
    var relay: CertificateRelay?, retiringRelay: CertificateRelay?, relayGeneration = 0, restartSessionGeneration: UInt64 = 0
    struct AppliedCredentials: Equatable { let server, group, username, passwordDigest: String }
    var activeConnectionServer: String?, activeConnectionProfileServer: String?, activeConnectionCredentials: AppliedCredentials?
    static func credentialDigest(_ secret: String) -> String { secret }
    var proxyOnlyRunning = false, proxyOnlyError: String?, proxyOnlyStatusVersion: UInt64 = 0
    var splitWarning: String?, dnsNotice: String?, canReadSplitActivity = false
    var preProtectionNotifyWork: DispatchWorkItem?, holdReminder: Timer?
    var statusReadVersion: UInt64 = 0, holdReadVersion: UInt64 = 0, serviceLosses = 0
    var connection: Service?

    var hasCredentials = true, keychainOpens = true, relayStarts = true
    /// Reads the person was asked about and refused since they last did something.
    var refusedReads = 0
    func storedPassword(server: String, username: String) -> String? {
        if passwordCache.key == username { return "secret" }
        guard keychainOpens else { refusedReads += 1; return nil }
        passwordCache.key = username
        return "secret"
    }
    final class PasswordCache { var key: String?; func invalidate() { key = nil } }
    let passwordCache = PasswordCache()
    var gatewayToAvoid: String?
    func applyCredentialsToRunningSession(certificateChanged: Bool) {}
    func prepareRelay(server: String, authorisedAddresses: [String]?, completion: @escaping (RelayPreparationFailure?) -> Void) {
        takeRelay(clearTrustNotice: false)?.stop()
        retiringRelay?.stop()
        retiringRelay = nil
        let generation = relayGeneration
        World.after(0.4) {
            guard generation == self.relayGeneration else { return }
            if self.relayStarts { self.relay = CertificateRelay() }
            completion(self.relayStarts ? nil : .retryable("本机转接启动失败"))
        }
    }
    func ensureConnection(onError: (() -> Void)? = nil, _ body: (Service) -> Void) {
        let new = connection == nil
        connection = Service.shared
        Service.shared.open(newConnection: new, onError, body)
    }
    func resetConnection() { connection = nil }
    func statusChanged(state: Int, detail: String) {
        DispatchQueue.main.async {
            self.statusReadVersion &+= 1
            self.markHelperReachable()
            self.onDemandDisconnect.recheck()
            self.applyState(stateCode: state, detail: detail)
        }
    }
    func fetchNetworkHeld(completion: @escaping (Bool?) -> Void) { ask({ $0.getNetworkHeld(withReply: $1) }, completion: completion) }
    static func dropEvent(_ state: State) -> Int { state.rawValue }
    func appendDrop(_ record: DropRecord) -> Int? { nil }
    func setupReachability() {}
    func updateReachability(unproven: Bool = false) {}
    func startObservationAttempt(gateway: String?) {}
    func scheduleDeferredHelperUpdateCheck() {}
    func probeHelperUnavailable(connectionRefused: Bool) {}
    func syncLoginChallenge(state: State, detail: String) {}
    func clearLoginChallenge() {}
    func syncProxyOnly() {}
    func updateEgressMonitoring() {}
    func syncPreProtectionNotice() {}
    func refreshPreProtectionFlows(notifyIfNeeded: Bool) {}
    func schedulePreProtectionNotificationCheck() {}
    func refreshPfConfirmed() {}
    func pushDirectDomains() {}
    func updateAllowNetworks(_ networks: [String], completion: @escaping (Bool) -> Void) {}
    func sendEgress(_ config: EgressProtection, completion: @escaping (Bool) -> Void) { completion(true) }
    func applyTerminalToDrop(_ reason: Int, retries: Int) {}
    func confirmRelayRecovery() {}
    func showGatewayRejection() { gatewayTrustFailed = true }
    func setAwaitingCertificatePermission(_ waiting: Bool) {}

    /* METHODS */
}

// MARK: - Actions and what must hold between them

enum Action: String, CaseIterable {
    case connect, disconnect, switchServer, saveServer, saveAccount, protectionOff, protectionOn
    case dialog, forcedDialog, closeDialog, restored, crash, offline, online, ruleOff, ruleOn, openPanel
    case slowCrash, deadService, hungService, gatewaySilent, relayFails, keychainRefused
}
enum Start: String, CaseIterable { case off, asking, preparing, confirming, connected, waitingForNetwork, uncached, lost, refused }

final class Run {
    let client = HelperClient()
    let service = Service()
    var wanted = false
    /// The user or a rule may open the network; nothing else may.
    var mayRelease = false
    var log: [String] = []
    static let servers = ["vpn-a.example", "vpn-b.example", "vpn-c.example"]
    var dialogOpen = false
    /// Another part of the App asks the service every 4 s (exit protection, the command line).
    let polls: Bool
    private var trouble: [String: Double] = [:]
    /// Turning protection off afterwards takes the sentence away, not the fact.
    var saidWhy = false

    init(protects: Bool, polls: Bool = false) {
        self.polls = polls
        World.reset()
        RelayLog.lines = []
        PhysicalNetwork.up = true
        NetworkFacts.ssid = "Home"
        ProfileStore.profile = Profile()
        ProfileStore.username = "user-1"
        var rule = OnDemandRule()
        rule.ssids = ["Office"]
        ProfileStore.settings = AppSettings(onDemandRules: [rule], isDropProtectionOn: protects)
        Service.shared = service
        HelperClient.shared = client
        service.client = client
        service.protects = protects
        service.client = client
        client.connection = service
        if polls { poll() }
        client.setupOnDemand()
        client.finishLaunchConnection(false)
        World.pass(1)
    }

    private func poll() {
        World.after(4, alive: { false }) { [weak self] in
            guard let self else { return }
            self.client.egressRPC({ proxy, done in proxy.getNetworkHeld { done($0) } }) { (_: Bool?) in }
            self.poll()
        }
    }

    func begin(_ start: Start) {
        guard start != .off else { return }
        if start == .uncached { service.cached = [] }
        if start == .waitingForNetwork { service.network(false); World.pass(3) }
        if start == .waitingForNetwork {
            // Only a login the App starts itself waits; a click is told at once (§106).
            wanted = true
            _ = client.connectWithStoredCredentials()
        } else {
            act(.connect)
        }
        switch start {
        case .preparing: World.pass(0.35)
        case .confirming: World.pass(2)
        case .connected: World.pass(8)
        case .waitingForNetwork: World.pass(1)
        case .uncached: World.pass(0.2)
        case .refused:
            service.refusesPassword = true
            World.pass(8)
            wanted = false
        case .lost: World.pass(8); act(.crash); World.pass(4)
        default: World.pass(0.01)
        }
    }

    func act(_ action: Action) {
        log.append(String(format: "%.2f %@", World.now, action.rawValue))
        if [.connect, .switchServer, .saveServer, .saveAccount].contains(action) { client.refusedReads = 0 }
        switch action {
        case .connect:
            if client.switchIsOn && !client.loginStopped && client.stoppedLogin == nil { return }
            wanted = true
            _ = client.connectWithStoredCredentials(manual: true)
        case .disconnect: wanted = false; mayRelease = true; client.disconnectByUser()
        case .switchServer: mayRelease = true; client.switchServer(to: nextServer())
        case .saveServer: ProfileStore.profile.server = nextServer(); client.loginSettingsSaved()
        case .saveAccount: ProfileStore.username = ProfileStore.username == "user-1" ? "user-2" : "user-1"; client.credentialsChanged()
        case .protectionOff, .protectionOn:
            guard ProfileStore.settings.isDropProtectionOn != (action == .protectionOn) else { return }
            mayRelease = true
            ProfileStore.settings.isDropProtectionOn = action == .protectionOn
            client.dropProtectionChanged()
        case .dialog: if !dialogOpen { dialogOpen = true; client.prepareForNetworkReset(); forced = false }
        case .forcedDialog: if !dialogOpen { dialogOpen = true; client.prepareForForcedRestore(); forced = true }
        case .closeDialog:
            guard dialogOpen else { return }
            dialogOpen = false
            if forced { client.forcedRestoreAbandoned() } else { client.networkResetCancelled() }
        case .restored:
            guard dialogOpen else { return }
            dialogOpen = false
            wanted = false
            service.reinstall()
            World.pass(2)
            client.networkResetFinished(persistDisabled: true, confirmedCleared: true)
        case .crash: service.crash()
        case .slowCrash:
            service.crash(startsAfter: [0.5, 3, 5.5, 7, 10][log.count % 5])
        case .deadService: service.crash(startsAfter: nil)
        case .hungService: service.hung = true
        case .gatewaySilent: service.gatewayWentSilent()
        case .relayFails: client.relayStarts = false
        case .keychainRefused: client.keychainOpens = false; client.passwordCache.invalidate()
        case .offline: service.network(false)
        case .online: service.network(true)
        case .ruleOff: mayRelease = true; NetworkFacts.ssid = "Office"; client.networkFacts.networkChanged()
        case .ruleOn:
            // Leaving a pause connects by design, also one that began while off (§84).
            if client.onDemandPaused { wanted = true }
            NetworkFacts.ssid = "Home"; client.networkFacts.networkChanged()
        case .openPanel: client.refreshStatus(); client.refreshHeld()
        }
    }
    private var forced = false
    private func nextServer() -> String {
        let at = Self.servers.firstIndex(of: ProfileStore.profile.server) ?? 0
        return Self.servers[(at + 1) % Self.servers.count]
    }

    var showsProgress: Bool {
        ![.disconnected, .connected].contains(client.panelConnectionState)
    }
    static let promises = ["正在", "自动", "等待"]
    /// A reason that says it is over, and not one that promises more.
    var reason: String? {
        if let notice = client.loginProtectionNotice, !Self.promises.contains(where: notice.contains) { return notice }
        return client.stoppedLogin ?? (client.authRefused ? "上次账号或密码被拒绝" : nil)
    }

    /// At any moment.
    func broken() -> String? {
        if reason != nil { saidWhy = true }
        // A disconnect the service does not answer is said, with the forced restore next to it (§134.4).
        if showsProgress && !World.pending && !service.engineWorks && !dialogOpen && !client.helperUnresponsive
            // A hung service tells nobody that its session ended; the App shows its last word.
            && !(service.hung && client.state != .disconnected)
            // Nor is the service's own state wrong next to the reason it cannot go on.
            && (service.engine == nil || reason == nil) { return "shows progress with nothing behind it" }
        if client.refusedReads > 1 { return "asks for the keychain again after a refusal" }
        if !mayRelease && service.releases > 0 { return "the hold was let go early" }
        return nil
    }
    /// After everything outside is well again and a minute has passed.
    func unfinished() -> String? {
        if let now = broken() { return now }
        if !ProfileStore.settings.isDropProtectionOn && service.held { return "held with protection off" }
        // The gateway's refusal ends the wish, too.
        if service.refusals > 0 && !client.loginIntentActive { wanted = false }
        if !wanted {
            if service.engine != nil || client.state != .disconnected { return "connects although it is switched off" }
            // The panel's own line covers a hold the App knows of: 未连接，网络仍处暂停（断开即恢复直连）.
            return service.held && reason == nil && !client.networkHeld ? "network held while off, no reason shown" : nil
        }
        if NetworkFacts.ssid == "Office", client.state == .disconnected, service.engine == nil { return showsProgress ? "waits against the rule" : nil }
        if client.state == .connected && service.state == 4 { return service.held ? "connected and held" : nil }
        if showsProgress && (service.engine == nil || reason == nil) { return "still shows progress after a minute" }
        guard reason != nil || client.gatewayTrustFailed || (saidWhy && !service.held) else { return "stopped and says nothing" }
        return nil
    }
    /// Lets time pass and looks twice a second: what may be off for a moment
    /// (an answer on its way) must not stay so.
    func pass(_ seconds: Double) -> String? {
        let end = World.now + seconds
        while World.now < end {
            World.pass(min(0.5, end - World.now))
            if let problem = broken() { return problem }
            let known = (service.heardSince.map { World.now - $0 > 1 } ?? false) && !dialogOpen
            // A connected App shows no hold; the state itself is checked next.
            let mismatch = known && client.state != .connected && client.networkHeld != service.held
            if lasts("held", mismatch, 6) {
                return client.networkHeld ? "says the network is blocked, it is not" : "the network is blocked and the App does not know"
            }
            // Six tries to reach the service, seven seconds apart.
            if lasts("connected", client.state == .connected && service.state != 4 && !dialogOpen && !service.hung, 45) { return "says connected, the session is gone" }
            if lasts("progress", showsProgress && service.engine != nil && !service.engineWorks && !World.pending && !dialogOpen && !client.helperUnresponsive && reason == nil, 1) {
                return "the engine waits for a relay that is gone"
            }
        }
        return nil
    }
    private func lasts(_ what: String, _ bad: Bool, _ limit: Double) -> Bool {
        guard bad else { trouble[what] = nil; return false }
        let since = trouble[what] ?? World.now
        trouble[what] = since
        return World.now - since > limit
    }
    /// While whatever is wrong stays wrong: the pauses grow.
    func persists() -> String? {
        if let problem = pass(75) { return problem }
        let recent = Dictionary(grouping: service.asked.filter { $0.at > World.now - 40 }, by: \.what)
        if let (what, times) = recent.first(where: { $0.value.count > 4 }) { return "asks for \(what) \(times.count) times in 40 s" }
        return nil
    }
    func heal() -> String? {
        client.relayStarts = true
        client.keychainOpens = true
        if !service.up { service.start() }
        service.hung = false
        if dialogOpen { act(.closeDialog) }
        if !PhysicalNetwork.up { act(.online) }
        return pass(70)
    }
    var picture: String {
        "state=\(client.state) held=\(service.held)/\(client.networkHeld) engine=\(service.engine ?? "-") notice=\(client.loginProtectionNotice ?? "-")"
            + " settled=\(client.loginSettled) intent=\(client.loginIntentActive) phones=\(service.phones) t=\(World.now)"
    }
}

@main struct LoginContinuity {
    static var runs = 0, stopped = 0
    static var reasons: [String: Int] = [:]
    static var failures: [String: (count: Int, first: String)] = [:]
    static func fail(_ what: String, _ name: String, _ run: Run) {
        let entry = failures[what] ?? (0, name + "\n    " + run.picture + "\n    " + (run.log + RelayLog.lines.suffix(25)).joined(separator: "\n    "))
        failures[what] = (entry.count + 1, entry.first)
    }

    static func order(_ start: Start, _ protects: Bool, _ actions: [Action], _ gap: Double, _ polls: Bool) {
        let run = Run(protects: protects, polls: polls)
        let name = "\(start) protection=\(protects) gap=\(gap)\(polls ? " polled" : "") " + actions.map(\.rawValue).joined(separator: " > ")
        runs += 1
        run.begin(start)
        for action in actions {
            run.act(action)
            if let problem = run.broken() { fail(problem, name, run); return }
            if let problem = run.pass(gap) ?? run.broken() { fail(problem, name, run); return }
        }
        if let problem = run.persists() ?? run.heal() ?? run.unfinished() { fail(problem, name, run); return }
        if run.wanted && run.client.state != .connected {
            stopped += 1
            reasons[run.reason ?? (run.client.onDemandPaused ? "rule" : "said before"), default: 0] += 1
        }
        // A refused password goes to the gateway again only when the user connects or saves another one.
        let asked = actions.filter { [.connect, .saveAccount].contains($0) }.count
        if start == .refused, run.service.refusals > 1 + asked { fail("tries a refused password again", name, run) }
        // Nothing here asks for a new login at the gateway: the phone rings once.
        let harmless: Set<Action> = [.dialog, .closeDialog, .protectionOff, .openPanel, .connect, .offline, .online, .relayFails]
        if start != .off, Set(actions).isSubset(of: harmless), run.service.phones > 1 { fail("asks on the phone again", name, run) }
    }

    static func check(_ ok: Bool, _ name: String, _ run: Run) {
        runs += 1
        if ok { print("ok   " + name) } else { fail("FAILED " + name, name, run) }
    }

    /// The five findings one by one, with the outcome each must have.
    static func findings() {
        for forced in [false, true] {
            let run = Run(protects: true)
            run.begin(.asking)
            run.act(forced ? .forcedDialog : .dialog)
            World.pass(1)
            run.act(.closeDialog)
            World.pass(10)
            check(run.client.state == .connected && run.service.phones == 1,
                  "1/5: the answer arrives behind the \(forced ? "forced " : "")restore dialog, closing it connects", run)
        }
        do {
            let run = Run(protects: true)
            run.begin(.asking)
            ProfileStore.profile.server = "vpn-b.example"  // No caller told the client.
            World.pass(10)
            check(run.service.connectedTo == "vpn-b.example", "1: a server changed under a pending start is connected", run)
        }
        do {
            let run = Run(protects: true)
            run.service.refusesPassword = true
            run.begin(.asking)
            World.pass(1.1)
            run.service.latency = 1  // The reason of the refused login comes late.
            World.pass(0.3)
            run.service.refusesPassword = false
            run.wanted = true
            _ = run.client.connectWithStoredCredentials(manual: true)
            run.service.latency = 0.05
            World.pass(15)
            check(run.client.state == .connected && !run.client.authRefused, "1: a late refusal leaves the login started since alone", run)
        }
        for (start, protects) in [(Start.connected, true), (.connected, false), (.waitingForNetwork, false), (.waitingForNetwork, true),
                                  (.preparing, false), (.asking, true), (.confirming, true)] {
            for twice in [false, true] {
                let run = Run(protects: protects)
                run.service.cached.insert("vpn-c.example")
                run.begin(start)
                run.act(.switchServer)
                if twice { World.pass(0.5); run.act(.switchServer) }
                World.pass(3)
                if !PhysicalNetwork.up { run.act(.online) }
                World.pass(20)
                check(run.service.connectedTo == (twice ? "vpn-c.example" : "vpn-b.example"),
                      "2: \(twice ? "two switches" : "a switch") while \(start), protection \(protects ? "on" : "off")", run)
            }
        }
        for (what, protects) in [("keychain", false), ("keychain", true), ("relay", false)] {
            let run = Run(protects: protects)
            run.begin(.connected)
            run.act(what == "keychain" ? .keychainRefused : .relayFails)
            run.act(.crash)
            World.pass(80)
            if what == "keychain" {
                check(!run.showsProgress && run.reason?.contains("钥匙串") == true,
                      "3: no password after a service crash ends the reconnecting and says so, protection \(protects ? "on" : "off")", run)
            } else {
                run.client.relayStarts = true
                World.pass(80)
                check(run.client.state == .connected, "3: a relay that starts later still gets the session back", run)
            }
        }
        do {
            let run = Run(protects: false)
            run.client.keychainOpens = false
            run.begin(.asking)
            World.pass(5)
            run.act(.openPanel)
            World.pass(1)
            check(!run.showsProgress && run.reason?.contains("钥匙串") == true && run.client.loginStopped,
                  "3: a first login without its password says so and stays off", run)
        }
        for action in [Action.saveAccount, .saveServer] {
            let run = Run(protects: true)
            run.begin(.waitingForNetwork)
            run.act(action)
            World.pass(1)
            run.act(.online)
            World.pass(15)
            check(run.client.state == .connected && run.service.engine == "\(ProfileStore.profile.server)|\(ProfileStore.username!)",
                  "4: \(action) while waiting for the network connects with it", run)
        }
        for forced in [false, true] {
            let run = Run(protects: true)
            run.begin(.connected)
            run.act(.crash)
            World.pass(0.5)
            run.act(forced ? .forcedDialog : .dialog)
            World.pass(6)
            run.act(.closeDialog)
            World.pass(20)
            check(run.client.state == .connected && run.service.phones == 1,
                  "5: the service crashed, the \(forced ? "forced " : "")restore was cancelled: the session comes back", run)
        }
        do {
            let run = Run(protects: true)
            run.begin(.connected)
            run.act(.switchServer)
            World.pass(0.3)
            run.act(.dialog)
            World.pass(3)
            run.act(.closeDialog)
            World.pass(15)
            check(run.service.connectedTo == "vpn-b.example", "small: a switch cut short by the restore dialog is finished", run)
        }
        do {
            let run = Run(protects: true)
            run.begin(.connected)
            run.act(.ruleOff)
            World.pass(8)
            run.act(.dialog)
            run.act(.ruleOn)
            World.pass(4)
            let before = run.client.state
            run.act(.closeDialog)
            World.pass(15)
            check(before == .disconnected && run.client.state == .connected, "small: a rule that connects behind the dialog is not lost", run)
        }
        for held in [false, true] {
            // §155: an unheld lookup is called off at the service, a hold in place is never opened.
            let run = Run(protects: true)
            run.begin(held ? .waitingForNetwork : .uncached)
            run.act(.switchServer)
            World.pass(20)
            check(held ? run.service.held && run.service.releases == 0 : run.service.connectedTo == "vpn-b.example",
                  "2: switching \(held ? "behind a hold keeps it closed" : "during a gateway lookup cancels that first")", run)
        }
        for wait in [0, 0.03, 0.5, 3] {
            let run = Run(protects: true)
            run.begin(.connected)
            run.act(.switchServer)
            World.pass(wait)
            run.act(.disconnect)
            World.pass(20)
            check(run.client.state == .disconnected && run.service.engine == nil && !run.service.held && run.service.phones == 1,
                  "2: a disconnect \(wait) s into a switch stays off", run)
        }
        do {
            let run = Run(protects: true)
            run.service.refusesPassword = true
            run.begin(.asking)
            World.pass(20)
            for action in [Action.dialog, .closeDialog, .protectionOff, .protectionOn, .offline, .online, .crash, .saveServer] {
                run.act(action)
                World.pass(8)
            }
            check(run.service.logins == 1 && run.service.phones == 0, "a refused password is tried once, whatever follows", run)
        }
    }

    /// What the first stand-ins were too kind to show (§175.5).
    static func review() {
        for protects in [false, true] {
            let run = Run(protects: protects)
            run.begin(.connected)
            run.act(.relayFails)
            run.act(.gatewaySilent)
            let while1 = run.persists()
            run.client.relayStarts = true
            World.pass(45)
            check(while1 == nil && run.client.state == .connected && run.service.phones == 1,
                  "r1: the relay fails while the service reconnects, protection \(protects ? "on" : "off"): tried until it starts (\(while1 ?? "-"))", run)
        }
        for forced in [false, true] {
            let run = Run(protects: true, polls: true)
            run.begin(.connected)
            run.act(forced ? .forcedDialog : .dialog)
            run.act(.crash)
            World.pass(8)
            run.act(.closeDialog)
            let bad = run.pass(20)
            check(bad == nil && run.client.state == .connected, "r2: the service restarts behind the \(forced ? "forced " : "")restore dialog", run)
        }
        for seconds in [0.5, 3, 5.5, 7, 10] {
            for switches in [false, true] {
                let run = Run(protects: true)
                run.begin(.connected)
                run.service.crash(startsAfter: seconds)
                if switches { World.pass(20); run.act(.switchServer) }
                let bad = run.pass(40)
                check(bad == nil && run.service.connectedTo == ProfileStore.profile.server,
                      "r3: the service takes \(seconds) s to start\(switches ? ", then another server is chosen" : "")", run)
            }
        }
        for start in [Start.off, .connected] {
            let run = Run(protects: true)
            run.begin(start)
            run.act(.deadService)
            let bad = run.pass(80)
            check(bad == nil && run.client.state != .connected && (start == .off || run.reason != nil),
                  "r3: the service never starts, from \(start): not called connected, and it says why (\(bad ?? "-"))", run)
        }
        do {
            let run = Run(protects: true)
            run.act(.hungService)
            run.begin(.asking)
            World.pass(1)
            run.act(.protectionOff)
            let bad = run.persists()
            check(bad == nil, "r4: waiting for the service after protection went off asks less and less (\(bad ?? "-"))", run)
        }
        for protects in [false, true] {
            let run = Run(protects: protects)
            run.act(.keychainRefused)
            run.begin(.asking)
            let bad = run.persists()
            for action in [Action.protectionOff, .protectionOn, .dialog, .closeDialog, .crash, .ruleOff, .ruleOn] { run.act(action); World.pass(6) }
            check(bad == nil && run.client.refusedReads == 1 && run.reason?.contains("钥匙串") == true,
                  "r5: a refused keychain is asked once, protection \(protects ? "on" : "off") (\(run.client.refusedReads))", run)
        }
        for wait in [0, 0.02, 0.06] {
            let run = Run(protects: true)
            run.service.cached = []
            run.act(.connect)
            World.pass(wait)
            run.act(.disconnect)
            World.pass(4)
            run.act(.saveAccount)
            check(!run.client.networkHeld && !run.service.held && run.pass(8) == nil, "r6: a disconnect \(wait) s after the click is not called blocked", run)
        }
    }

    static func main() {
        setbuf(stdout, nil)
        if !CommandLine.arguments.contains("orderings") { findings(); review() }
        // Every pair from every start with two gaps; every triple once from a
        // start that moves along. `part parts` shares the work, `all` runs the
        // triples from every start.
        let numbers = CommandLine.arguments.dropFirst().compactMap { Int($0) }
        let all = CommandLine.arguments.contains("all")
        var index = 0
        func mine() -> Bool { index += 1; return numbers.count < 2 || index % numbers[1] == numbers[0] }
        let gaps = [0, 0.3, 1.2, 4]
        let begins = Start.allCases.flatMap { start in [true, false].map { (start, $0) } }
        for (at, begin) in begins.enumerated() {
            for (i, a) in Action.allCases.enumerated() {
                for (j, b) in Action.allCases.enumerated() {
                    for k in [0, 2] where mine() { order(begin.0, begin.1, [a, b], gaps[(i + j + k + at) % 4], (i + j + at / 2) % 2 == 0) }
                    for (k, c) in Action.allCases.enumerated()
                    where (all || (i * 7 + j * 3 + k) % begins.count == at) && mine() {
                        order(begin.0, begin.1, [a, b, c], gaps[(i + k + at) % 4], (i + j + k) % 2 == 0)
                    }
                }
            }
        }
        print("orderings: \(runs), ended with a reason instead of a connection: \(stopped)")
        for (reason, count) in reasons.sorted(by: { $0.value > $1.value }) { print("  \(count) \(reason)") }
        for (what, entry) in failures.sorted(by: { $0.key < $1.key }) { print("FAIL \(what): \(entry.count)\n  first: \(entry.first)") }
        exit(failures.isEmpty ? 0 : 1)
    }
}
