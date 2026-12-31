#!/usr/bin/env python3
"""Compile real HelperClient I/O bindings against deterministic XPC stubs.
Policy fault sequences live in Rust on_demand/runtime.rs, not duplicated here.
"""
from pathlib import Path
import sys
root, output = map(Path, sys.argv[1:])
source = '\n'.join(path.read_text() for path in sorted((root / 'Sources/App').glob('HelperClient*.swift')))
def block(text, marker):
    start = text.index(marker)
    opening = text.index('{', start)
    if 'func ' in marker:
        paren = text.index('(', start)
        level = 0
        for at in range(paren, len(text)):
            level += (text[at] == '(') - (text[at] == ')')
            if level == 0:
                opening = text.index('{', at + 1)
                break
    depth = 0
    for end in range(opening, len(text)):
        if text[end] == '{':
            depth += 1
        elif text[end] == '}':
            depth -= 1
            if depth == 0:
                return text[start:end + 1]
    raise ValueError(marker)

methods = [
    'var engineCutOff:', 'struct ServiceMark', 'var stopUnconfirmed:', 'enum EngineRequest', 'func readStateAgain()', 'var localNetworkRecoveryUnconfirmed:',
    'func setupOnDemandDisconnection()', 'func verifyOnDemandIdle(',
    'func connectWithStoredCredentials(', 'func startStoredConnection(', 'func disconnect(\n', 'enum AskOutcome<Value>', 'func ask<Value>(', 'func askDetailed<Value>(', 'func retire(', 'func scheduleRestartRecovery(', 'func recoverAfterInterruption(', 'func giveUpOnService()', 'func endRestartRecovery()', 'func serviceAnswered()',
    'func cancelProtectedLoginRetry()', 'func protectedLoginPathChanged()', 'func protectedLoginPreviousStopFinished()', 'func scheduleProtectedLoginRetry(',
    'func onDemandSettingsChanged()', 'func prepareForForcedRestore()',
    'func forcedRestoreAbandoned()', 'func forcedRestoreDone(', 'func disconnectByUser()',
    'func prepareForNetworkReset()', 'func networkResetCancelled()', 'func networkResetFinished(',
    'func cancelServiceSync()', 'func applyAuthoritativeNetworkHeld(', 'func syncStateAfterServiceRestart(', 'private func attemptServiceSync(',
    'var mayPrepareLoginGateway:', 'func resetGatewayPreparation(', 'func expireGatewayPreparation()',
    'func prepareGatewayForConnection(', 'private func prepareDirectLogin(',
    'func prepareGatewayWhileDirect(', 'func isGatewayPreparationCurrent(', 'func prepareUncachedGateway(',
    'func watchLogin(', 'var loginAwaitsEngine:', 'func loginStepFailed(',
    'static func ownLoginError(', 'func clearOwnLoginError(', 'private func updateOwnLoginError(',
    'func refreshStatus()', 'func refreshHeld()', 'func resumeOwnSessionIfOrphaned(',
    'func dropProtectionChanged()', 'func continueWithoutProtection()', 'private func letGoAndStart()',
    'func updateNetworkHeld(for', 'func applyCredentialsToRunningSession(', 'func whenOwnEngineStopped(', 'func retryLoginLater()',
]
body = '\n'.join(block(source, marker) for marker in methods)
body += '\n' + next(line for line in source.splitlines() if 'static let servicePatience' in line)
assert 'updateNetworkHeld(for: parsed)' in block(source, 'func applyState(')
assert 'manager.state != .disconnected' in (root / 'Sources/App/DiagnosticCheckup.swift').read_text()
# The ordering fixtures use a synthetic engine start. Entry fixtures opt in to the complete production method.
body = body.replace('func startStoredConnection(allowLookup:', 'func exerciseStoredConnection(allowLookup:', 1)
body = body.replace('private func updateOwnLoginError(', 'func updateOwnLoginError(', 1)
readiness = block((root / 'Sources/App/LoginGatewayPreparation.swift').read_text(), 'enum LoginGatewayReadiness')
readiness += '\n' + block(source, 'struct ReachedGateway')
panel_action = block((root / 'Sources/App/PanelAndSettings.swift').read_text(), 'private var primaryButton:')
assert 'manager.loginGatewayReadiness' not in panel_action
assert 'onStart()' in panel_action and 'ProtectedLoginNotice.preparingGateway' in panel_action
assert 'Button(preparing ? "取消连接"' in panel_action and 'onStop()' in panel_action
callbacks = '\n'.join(block(source, marker) for marker in [
    'onDemand.disconnect =', 'onDemand.waiting =', 'onDemand.connect =', 'onDemand.connectAtLaunch =',
    'onDemand.stopUser =', 'onDemand.recheck =', 'onDemand.changed =', 'onDemand.refreshService ='])
view = (root / 'Sources/App/OnDemandSettings.swift').read_text()
editor = view[view.index('private struct OnDemandRuleEditor'):]
fill_methods = '\n'.join(block(editor, marker).replace('private func ', 'func ', 1) for marker in [
    'private func fillCurrentNetwork()', 'private func stopFill()', 'private func values('])
fill_methods = fill_methods.replace('monitor.pathUpdateHandler = { path in', 'monitor.pathUpdateHandler = { [self] path in')
fill_methods = fill_methods.replace('DispatchQueue.main.async {', 'DispatchQueue.main.async { [self] in')
fill_methods = fill_methods.replace('deadline: .now() + 3) {', 'deadline: .now() + 3) { [self] in')
disappear = block(view, '.onDisappear')[len('.onDisappear'):].replace('{', '{ [self] in', 1)

fixture = r'''
import Foundation
struct DispatchQueue {
    init(label: String) {}
    static let main = Queue()
    static func global(qos: DispatchQoS.QoSClass) -> Queue { main }
}
final class Queue {
    var timers: [() -> Void] = [] { didSet { if timers.isEmpty { delays = [] } } }
    var delays: [Double] = []
    func async(execute: () -> Void) { execute() }
    func asyncAfter(deadline: DispatchTime, execute: @escaping () -> Void) {
        let now = DispatchTime.now().uptimeNanoseconds
        delays.append(deadline.uptimeNanoseconds > now ? (Double(deadline.uptimeNanoseconds - now) / 1e9).rounded() : 0)
        timers.append(execute)
    }
    /// Runs what is due by `seconds`, as if that much time had passed.
    func pass(_ seconds: Double) {
        let due = zip(delays, timers).filter { $0.0 <= seconds }, later = zip(delays, timers).filter { $0.0 > seconds }
        timers = later.map(\.1)
        delays = later.map { $0.0 - seconds }
        due.sorted { $0.0 < $1.0 }.forEach { $0.1() }
    }
    func asyncAfter(deadline: DispatchTime, execute work: DispatchWorkItem) {
        asyncAfter(deadline: deadline) { if !work.isCancelled { work.perform() } }
    }
}
struct AppRole { static let isSettings = false }
enum RelayLog { static var lines: [String] = []; static func write(_ line: String) { lines.append(line) } }
final class SettingsLink { static let shared = SettingsLink(); func send(_ action: String) {} }
struct Settings {
    struct Egress { var enabled = false }
    var onDemandEnabled: Bool?
    var onDemandRules: [OnDemandRule]?
    var isDropProtectionOn = true
    var clientCertificate: String?
    var activeProxyRoutes: [String] = []
    var proxiesPaused = false
    var egressProtection: Egress?
}
struct Profile { var server = "vpn-a.example"; var group = "" }
enum ProfileStore {
    static var settings = Settings(onDemandEnabled: true, onDemandRules: [])
    static var profile = Profile()
    static var saveCount = 0
    static var lastUpdatingEgress = false
    static func loadAppSettings() -> Settings { settings }
    static func saveAppSettings(_ value: Settings, updatingEgress: Bool = false) {
        settings = value
        saveCount += 1
        lastUpdatingEgress = updatingEgress
    }
    static func loadProfile() -> Profile { profile }
    static func saveProfile(_ value: Profile) { profile = value }
    static var username: String? = "fixture-user"
    static func loadUsername() -> String? { username }
}
enum HelperInstaller { static var installedHelperMatchesBundle = true }
struct Tracker { func noteUserStop() {} }
enum CLIOrchestrator { static let defaultSupportDir = URL(fileURLWithPath: "/") }
enum LoginGatewayCache { static func rememberConnected(in dir: URL, target: String, peer: String) -> Bool { true } }
struct GatewayAddress: Equatable {
    let server: String
    var host: String { server }
    init?(_ server: String) { self.server = server }
}
enum CiscoProfiles { static func resolve(_ name: String) -> String { name } }
enum PhysicalNetwork {
    static var available = true
    static func current() -> String? { available ? "en0" : nil }
}
var directRoute = true
func ac_login_direct_route() -> Bool { directRoute }
final class LoginGatewayPreparation {
    static let directLoginBudget: DispatchTimeInterval = .seconds(10)
    var landing: String?
    var directLogin = false
    enum Status { case idle, preparing, ready, unavailable, certificateRejected, timedOut, dnsFailed }
    var phase: Status = .idle
    var checks = 0
    var done: (() -> Void)?
    func status(for target: GatewayAddress) -> Status { phase }
    func confirmDirect() {}
    func prepareWhileDirect(_ target: GatewayAddress, completion: @escaping () -> Void) -> Status {
        prepareWhileDirect(target, deadline: .now() + 2, completion: completion)
    }
    func prepareWhileDirect(_ target: GatewayAddress, deadline: DispatchTime,
                            joinOnly: Bool = false, directLogin: Bool = false, completion: @escaping () -> Void) -> Status {
        self.directLogin = directLogin
        if joinOnly && phase != .preparing { return phase }
        guard DispatchTime.now() < deadline else { return .unavailable }
        if phase == .ready { return .ready }
        if phase != .preparing { checks += 1 }
        phase = .preparing
        done = completion
        return phase
    }
    func takeResultForIntent(_ target: GatewayAddress?) -> (address: String?, certificateRejected: Bool) {
        let result = (phase == .ready ? "192.0.2.7" : nil, phase == .certificateRejected)
        cancel()
        return result
    }
    func takeLandingForIntent(_ target: GatewayAddress?) -> (address: String?, addresses: [String], server: String?, certificateRejected: Bool, redirected: Bool) {
        let result = takeResultForIntent(target)
        let list = result.address.map { [$0] } ?? []
        return (result.address, list, landing, result.certificateRejected, landing != nil)
    }
    func cancel() { phase = .idle; done = nil }
}
LOGIN_GATEWAY_READINESS
PROTECTED_NOTICE
final class Resource {
    var pathUpdateHandler: (() -> Void)?
    var cancelled = false
    func cancel() { cancelled = true }
}
struct FactsReader { func watch(enabled: Bool) {} }
final class Relay {
    var stopped = false
    var gatewayEndpoint: String? = "192.0.2.7:443"
    var activeCertificateDigest = "cert-a"
    static var selectedExists = true
    static var selectedDigest = "cert-a"
    struct ClientIdentity { let digest: String }
    static func selectedIdentity(digest: String?) -> ClientIdentity? {
        selectedExists ? ClientIdentity(digest: digest ?? selectedDigest) : nil
    }
    func stop() { stopped = true }
    func repeatUnreachable() {}
}
enum GatewayMemory {
    static func load(_ host: String) -> (last: String?, addresses: [String]) { (nil, []) }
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
typealias CertificateRelay = Relay
typealias AlwaysConnectHelperProtocol = Proxy
final class Proxy {
    var code = 1
    var held = false
    var cachedGateway = true
    var stoppingPrevious = false
    var opens = 0
    var forceOfflineOnce = false
    var finishPeers: [String] = []
    func requestProtectedLogin(_ server: String, candidate: String, rejected: Bool,
                               allowPreparation: Bool, deadline: UInt64,
                               withReply reply: @escaping (UInt64, Bool, [String], String) -> Void) {
        opens += 1
        enqueue {
            let offline = !PhysicalNetwork.available || self.forceOfflineOnce
            self.forceOfflineOnce = false
            if offline {
                self.held = true
                reply(0, false, [], ProtectedLoginNotice.physicalNetworkUnavailable)
            }
            else if self.stoppingPrevious && allowPreparation && !rejected && candidate.isEmpty && !self.cachedGateway && !self.held {
                reply(0, false, [], ProtectedLoginNotice.previousSessionStopping)
            }
            else if rejected { reply(0, false, [], ProtectedLoginNotice.noTrustedAddress) }
            else if self.cachedGateway || !candidate.isEmpty { reply(0, true, ["192.0.2.7"], "") }
            else if allowPreparation && !self.held { reply(1, false, [], "") }
            else { reply(0, false, [], ProtectedLoginNotice.preparationUnavailable) }
        }
    }
    func finishProtectedLogin(_ ticket: UInt64, candidate: String, withReply reply: @escaping (Bool, [String], String) -> Void) {
        finishPeers.append(candidate)
        held = true
        reply(!candidate.isEmpty, candidate.isEmpty ? [] : [candidate], candidate.isEmpty ? ProtectedLoginNotice.noTrustedAddress : "")
    }
    var blocked = false
    var stopPending = false
    var dropsStatus = false
    var delayedStatus: [() -> Void] = []
    var queue: [() -> Void] = []
    var replies: [() -> Void] = []
    var calls: [String] = []
    func enqueue(_ work: @escaping () -> Void) { queue.append(work); drain() }
    func drain() { while !blocked && !queue.isEmpty { queue.removeFirst()() } }
    func disconnect(_ reply: @escaping () -> Void) {
        enqueue {
            self.calls.append("disconnect")
            if !self.stopPending { self.code = 0 }
            self.held = false
            self.replies.append(reply)
        }
    }
    func getStatus(_ reply: @escaping (Int, String) -> Void) {
        enqueue { self.calls.append("status"); if !self.dropsStatus { reply(self.code, "") } else { self.delayedStatus.append { reply(self.code, "") } } }
    }
    func getNetworkHeld(withReply reply: @escaping (Bool) -> Void) {
        enqueue { self.calls.append("held"); reply(self.held) }
    }
    var ownHoldReplies: [(Bool) -> Void] = []
    func getOwnProtectionHeld(withReply reply: @escaping (Bool) -> Void) { ownHoldReplies.append(reply) }
}
final class Client {
    enum State: Int { case disconnected, connecting, authenticating, awaitingApproval, connected, reconnecting }
    /// A session set up by a test counts as the user's, as one found at launch does.
    var state = State.disconnected {
        didSet { if state != .disconnected && sessions.untouched { loginIntentActive = true } }
    }
    var networkHeld = false
    var endingApp = false
    var protectsDrops: Bool { ProfileStore.loadAppSettings().isDropProtectionOn }
    var pendingProtectedStart: UInt64?
    let protectedLoginRetry = ProtectedLoginRetryMachine()
    var protectedLoginRetryTimer: DispatchWorkItem?
    let serviceSync = ServiceSyncMachine()
    var serviceSyncWorkItem: DispatchWorkItem?
    var serviceSyncInFlight = false
    var wakeProtectedLoginForNetwork: (() -> Void)?
    var wakeProtectedLoginForPreviousStop: (() -> Void)?
    var activePreparationKey: String?
    var preparingEngine = false {
        didSet { if !preparingEngine { activePreparationKey = nil } }
    }
    var protectedLoginRetryPending: Bool { protectedLoginRetry.pending }
    let loginWatch = OnDemandMachine("login_watch")
    var loginWatchRetrying = false
    var loginStepFailure: String?
    var splitWarning: String?
    var loginIntentActive = false, loginSettled = false, loginSession: UInt64 = 0, loginAllowsLookup = false, loginAnswerDue = false
    var loginStart = ProtectedLoginStart.automatic, loginStartUnfinished = false, loginLookupEnds = DispatchTime.now()
    var sessionLostWithService = false, sessionStopExpected = false, loginReachedEngine = false, sessionRestarting = false
    var serverSwitchDeferred = false, keychainRefused = false, sessionWasUp = false, serviceLosses = 0
    var engineRelay: Relay?, engineRequest = EngineRequest.none, stopAsked: ServiceMark?
    var serviceMark: ServiceMark { ServiceMark(process: 0, losses: serviceLosses) }
    var dropProtectionUntold = false, restartRecoveryAsking = false
    func recoverAfterInterruption(wasActive: Bool) { recoverAfterInterruption() }
    func fetchSessionInfo(completion: @escaping ((Int, Int)?) -> Void) { completion((1, 0)) }
    var gatewayTrustFailed = false
    var rejectedLoginHeld = false
    let loginPreparation = LoginGatewayPreparation()
    var loginPreparationRequest: UInt64 = 0
    var loginPreparationForConnection: UInt64?
    var loginPreparationTarget: GatewayAddress?
    var loginPreparationProfileName: String?
    var loginGatewayReadiness = LoginGatewayReadiness.idle
    var cachedReplies: [(Bool?) -> Void] = []
    var holdReplies: [(Bool?) -> Void] = []
    var loginProtectionNotice: String?
    var reachedGateway = ReachedGateway()
    func clearLoginChallenge() {}
    let onDemand = OnDemandController()
    let onDemandDisconnect = OnDemandDisconnect()
    let sessions = SessionTickets()
    var onDemandPaused = false
    var onDemandRuleName: String?
    var authRefused = false
    var terminalReasonCode = 0
    var awaitingRestartRecovery = false
    var restartRecoveryPending = false
    var restartRecoveryGeneration = 0
    var onDemandDebounce: DispatchWorkItem?
    var pendingOnDemandFacts: Int?
    let networkFacts = FactsReader()
    let dropTracker = Tracker()
    var resettingNetwork = false
    var connection: AnyObject? = nil
    var helperAvailable = true
    var helperConnectionRefused = false
    func probeHelperUnavailable(connectionRefused: Bool) {}
    func markHelperUnreachable() { helperAvailable = false }
    var helperUnresponsive = false
    var hasCredentials = true
    var starts = 0
    var oldStateNotice: String?
    var lastError: String?
    var activeExpiredCertificateNotice: String?
    var detail = ""
    var restartSessionGeneration: UInt64 = 0
    var pfConfirmed = true
    func refreshPfConfirmed() {}
    func scheduleDeferredHelperUpdateCheck() {}
    struct AppliedCredentials: Equatable {
        let server: String
        let group: String
        let username: String
        let passwordDigest: String
    }
    var activeConnectionServer: String?
    var activeConnectionProfileServer: String?
    var activeConnectionCredentials: AppliedCredentials?
    static func credentialDigest(_ secret: String) -> String { "sha:\(secret)" }
    var storedPasswordValue: String? = "secret-1"
    var liveConnectCalls: [(server: String, group: String, user: String, password: String)] = []
    var liveOwnStarts: [(server: String, group: String, password: String, peers: [String]?)] = []
    func storedPassword(server: String, username: String) -> String? { storedPasswordValue }
    func connect(server: String, group: String, username: String, password: String, session: UInt64) {
        liveConnectCalls.append((server, group, username, password))
    }
    func startOwnConnection(_ profile: Profile, username: String, password: String,
                            server: String, addresses: [String]?, session: UInt64) {
        liveOwnStarts.append((server, profile.group, password, addresses))
    }
    var relay: Relay? = Relay()
    var retiringRelay: Relay?
    var statusReadVersion: UInt64 = 0
    var holdReadVersion: UInt64 = 0
    var showsConnected: Bool { state == .connected && !gatewayTrustFailed }
    var isDisconnecting: Bool { state == .disconnected && detail == "正在断开…" }
    var splitActivity: String?
    var switchIsOn: Bool { proxy.code != 0 || proxy.held }
    let proxy = Proxy()
    init() {
        setupOnDemandDisconnection()
        CALLBACKS
        onDemand.active = { true }
        onDemand.collect = { _, done in done(OnDemandFacts(network: "wifi", ssid: "Example-WiFi")) }
        var rule = OnDemandRule()
        rule.ssids = ["Example-WiFi"]
        ProfileStore.settings = Settings(onDemandEnabled: true, onDemandRules: [rule])
    }
    func resetConnection() {}
    func updateEgressMonitoring() {}
    func syncPreProtectionNotice() {}
    func refreshAfterDropSetting() { refreshHeld() }
    /// The service lets go of the network when protection goes off; silent = no answer.
    func pushDropProtection(completion: (() -> Void)? = nil) {
        dropPushes.append(protectsDrops)
        if rpcSilent { completion?(); return }
        proxy.enqueue {
            if !self.protectsDrops { self.proxy.held = false }
            completion?()
        }
    }
    var dropPushes: [Bool] = []
    func updateHoldReminder() {}
    func ensureConnection(onError: (() -> Void)? = nil, _ body: (Proxy) -> Void) { body(proxy) }
    func takeRelay() -> Relay? { let current = relay; relay = nil; return current }
    func fetchNetworkHeld(completion: @escaping (Bool?) -> Void) { holdReplies.append(completion) }
    func fetchTrustedLoginGateway(_ server: String, completion: @escaping (Bool?) -> Void) {
        cachedReplies.append(completion)
    }
    func applyState(stateCode: Int, detail: String) { state = State(rawValue: stateCode)! }
    func markHelperReachable() { helperUnresponsive = false; helperAvailable = true; restartRecoveryPending = false }
    /// The service gives no answer within the App's 3 s.
    var rpcSilent = false
    func egressRPC<Value>(late: (() -> Void)? = nil, _ call: @escaping (Proxy, @escaping (Value) -> Void) -> Void, completion: @escaping (Value?) -> Void) {
        if rpcSilent { completion(nil); return }
        call(proxy) { completion($0) }
    }
    var exerciseCommonLogin = false
    func startObservationAttempt(gateway: String?) {}
    func startStoredConnection(allowLookup: Bool = false, start: ProtectedLoginStart = .automatic,
                               retry: Bool = false) -> Bool {
        if exerciseCommonLogin { return exerciseStoredConnection(allowLookup: allowLookup, start: start, retry: retry) }
        loginIntentActive = true
        loginSession = sessions.start()
        preparingEngine = true
        starts += 1
        proxy.code = 1
        return true
    }
    var proxyOnlyRunning = false
    var proxyOnlyError: String?
    var directDomainPushes = 0
    func showGatewayRejection() { gatewayTrustFailed = true }
    func syncProxyOnly() {}
    func stopProxyOnly() {}
    func pushDirectDomains() { directDomainPushes += 1 }
    var startedServer: String?
    var startedPeers: [String]?
    var holdPreparingEngine = false
    func continueStoredConnection(_ profile: Profile, username: String, server: String, addresses: [String]?, session: UInt64) -> Bool {
        startedServer = server
        startedPeers = addresses
        if holdPreparingEngine { preparingEngine = true }
        starts += 1
        proxy.code = 1
        return true
    }
    METHODS
}
final class NWPathMonitor {
    static var latest: NWPathMonitor?
    var pathUpdateHandler: ((Int) -> Void)?
    var cancelled = false
    init() { Self.latest = self }
    func start(queue: DispatchQueue) {}
    func cancel() { cancelled = true }
}
final class NetworkFacts {
    static var authorizationRequested = false
    func collect(path: Int, needsSSID: Bool, requestLocationAuthorization: Bool) -> OnDemandFacts {
        Self.authorizationRequested = requestLocationAuthorization
        return OnDemandFacts(network: "wifi", ssid: nil, domains: ["corp.example.com", "example.net"], servers: ["192.0.2.53"])
    }
}
final class RuleEditor {
    var rule = OnDemandRule(network: "wired")
    var filling = false
    var fillGeneration = 0
    var fillMonitor: NWPathMonitor?
    var fillReader: NetworkFacts?
    var fillNote: String?
    var ssids = "Custom"
    var domains = "Corp.Example.COM"
    var servers = "192.0.2.54"
    EDITOR_FILL_BODY
}
final class ViewLifecycle {
    var testing = true
    var testGeneration = 1
    var testProbe: Resource? = Resource()
    var testMonitor: Resource? = Resource()
    var testFacts: Resource? = Resource()
    func disappear() { let callback: () -> Void = DISAPPEAR; callback() }
}
@main struct WiringTest {
    static var count = 0
    static func check(_ result: @autoclosure () -> Bool, _ name: String) {
        guard result() else { print("FAIL " + name); exit(1) }
        count += 1
        print("PASS " + name)
    }
    static func main() {
        setbuf(stdout, nil)
        let prelogin = Client()
        prelogin.state = .connecting
        prelogin.proxy.blocked = true
        prelogin.proxy.held = true
        let waitingRelay = prelogin.relay!
        prelogin.disconnect()
        check(waitingRelay.stopped && prelogin.retiringRelay == nil, "pre-login disconnect stops the relay before XPC replies")
        prelogin.proxy.blocked = false
        prelogin.proxy.drain()
        check(prelogin.proxy.code == 0 && !prelogin.proxy.held, "disconnect goes direct")
        let connected = Client()
        connected.state = .connected
        let activeRelay = connected.relay!
        connected.disconnect(onLocalStopped: {})
        check(!activeRelay.stopped && connected.retiringRelay === activeRelay, "connected disconnect keeps the relay for logout")

        // §134.4: the App ends its own relay, whatever the service does.
        let hung = Client()
        hung.state = .connected
        hung.proxy.blocked = true
        DispatchQueue.main.timers = []
        let hungRelay = hung.relay!
        var outcomes: [Bool] = []
        hung.disconnect(completion: { outcomes.append($0) })
        DispatchQueue.main.pass(4)
        check(outcomes.isEmpty && !hung.helperUnresponsive && !hungRelay.stopped, "a slow disconnect still has time to log out")
        DispatchQueue.main.pass(1)
        check(outcomes == [false] && hung.helperUnresponsive, "a silent service ends the request and offers the forced restore")
        DispatchQueue.main.pass(6)
        check(hungRelay.stopped && hung.retiringRelay == nil, "the local port is released although the service never answered")
        hung.proxy.blocked = false
        hung.proxy.drain()
        hung.proxy.replies.forEach { $0() }
        check(outcomes == [false], "the late reply does not end the request a second time")

        // The service is replaced before it confirmed the disconnect.
        for stopped in [false, true] {
            let replaced = Client()
            replaced.state = .connected
            replaced.proxy.blocked = true
            if stopped { replaced.disconnect(); DispatchQueue.main.pass(5) }
            replaced.proxy.queue = []
            replaced.proxy.calls = []
            replaced.proxy.code = 0
            replaced.proxy.held = true
            replaced.proxy.blocked = false
            replaced.awaitingRestartRecovery = true
            replaced.recoverAfterInterruption(wasActive: true)
            check(replaced.starts == (stopped ? 0 : 1), stopped ? "a new service never reconnects what the user disconnected"
                  : "a new service gets the session back")
            check(replaced.proxy.calls.contains("disconnect") == stopped && replaced.proxy.held != stopped,
                  "the disconnect reaches the new service, which lets go of the network")
        }
        // Said again to the new service before the recovery ran.
        let answered = Client()
        answered.state = .connected
        answered.awaitingRestartRecovery = true
        answered.proxy.code = 0
        answered.disconnect()
        answered.proxy.replies.removeFirst()()
        answered.recoverAfterInterruption(wasActive: true)
        check(answered.starts == 0, "a confirmed disconnect ends the recovery of the old session")

        let prompt = Client()
        prompt.state = .connected
        DispatchQueue.main.timers = []
        let promptRelay = prompt.relay!
        prompt.disconnect(completion: { outcomes.append($0) })
        prompt.proxy.replies.removeFirst()()
        DispatchQueue.main.pass(5)
        check(outcomes == [false, true] && !promptRelay.stopped && !prompt.helperUnresponsive, "an answered disconnect keeps the relay for the logout")
        DispatchQueue.main.pass(1)
        check(promptRelay.stopped && prompt.retiringRelay == nil, "the relay stops six seconds after the answer")
        DispatchQueue.main.timers = []

        prelogin.updateOwnLoginError(state: .connecting, detail: "VPN 网关拒绝连接")
        let statusError = prelogin.lastError.flatMap { ControlWire.owned(ac_control_status_label("detail", $0)) }
        check(statusError == "VPN 网关拒绝连接", "status has the allowlisted first connection error")
        prelogin.updateOwnLoginError(state: .disconnected, detail: "")
        check(prelogin.lastError == nil, "disconnected status clears the transport error")

        let retrying = Client()
        retrying.state = .reconnecting
        retrying.proxy.held = true // Legacy recovery may still have a route journal.
        retrying.updateNetworkHeld(for: .reconnecting)
        retrying.proxy.ownHoldReplies.removeFirst()(false)
        check(!retrying.networkHeld, "reconnecting and a route journal alone do not mean blocked")
        retrying.updateNetworkHeld(for: .reconnecting)
        retrying.proxy.ownHoldReplies.removeFirst()(true)
        check(retrying.networkHeld, "a confirmed own hold is visible while reconnecting")
        retrying.updateNetworkHeld(for: .reconnecting)
        let staleHold = retrying.proxy.ownHoldReplies.removeFirst()
        retrying.updateNetworkHeld(for: .reconnecting)
        retrying.proxy.ownHoldReplies.removeFirst()(false)
        staleHold(true)
        check(!retrying.networkHeld, "a stale reply cannot restore a released hold in the same phase")
        retrying.updateNetworkHeld(for: .reconnecting)
        retrying.proxy.ownHoldReplies.removeFirst()(true)
        retrying.state = .awaitingApproval
        retrying.updateNetworkHeld(for: .awaitingApproval)
        let approvalHold = retrying.proxy.ownHoldReplies.removeFirst()
        check(retrying.networkHeld, "holding stays visible while waiting for approval")
        retrying.state = .connected
        retrying.updateNetworkHeld(for: .connected)
        approvalHold(true)
        check(!retrying.networkHeld, "tunnel recovery clears the hold and invalidates the earlier reply")
        retrying.state = .disconnected
        retrying.networkHeld = true
        retrying.updateNetworkHeld(for: .disconnected)
        retrying.holdReplies.removeFirst()(nil)
        check(retrying.networkHeld, "a missing hold read cannot report that confirmed protection was released")

        let stopDuringLogin = Client()
        ProfileStore.settings.onDemandEnabled = false
        stopDuringLogin.onDemandSettingsChanged()
        stopDuringLogin.state = .authenticating
        stopDuringLogin.proxy.code = Client.State.authenticating.rawValue
        stopDuringLogin.proxy.stopPending = true
        stopDuringLogin.disconnectByUser()
        check(stopDuringLogin.proxy.replies.count == 1, "the background service accepted disconnect")
        stopDuringLogin.proxy.replies.removeFirst()()
        check(stopDuringLogin.state == .authenticating && stopDuringLogin.starts == 0,
              "disconnect acknowledgement may still show authentication but never starts a new engine")
        stopDuringLogin.proxy.code = Client.State.disconnected.rawValue
        stopDuringLogin.refreshStatus()
        check(stopDuringLogin.state == .disconnected && stopDuringLogin.starts == 0,
              "status settles after the background service finishes the stop")

        let atLaunch = Client()
        ProfileStore.settings.onDemandEnabled = false
        atLaunch.onDemandSettingsChanged()
        atLaunch.relay = nil
        atLaunch.proxy.code = Client.State.authenticating.rawValue
        atLaunch.refreshStatus()
        atLaunch.refreshStatus()
        check(atLaunch.starts == 1, "a fresh App recovers an orphaned connection only once")
        let client = Client()
        client.onDemandSettingsChanged()
        check(client.onDemandPaused && !client.onDemandDisconnect.waiting,
              "production bindings execute stop and pass raw observations to Rust without a disconnect reply")
        check(client.proxy.calls == ["disconnect", "status", "held"], "idle reads fence disconnect on the same proxy")
        _ = client.connectWithStoredCredentials(manual: true)
        check(client.starts == 1, "production manual entry dispatches Rust start action")
        client.proxy.replies.forEach { $0() }
        check(client.starts == 1 && client.proxy.code == 1, "late reply is forwarded without touching the new session")

        let queued = Client()
        queued.proxy.blocked = true
        queued.onDemandSettingsChanged()
        _ = queued.connectWithStoredCredentials(manual: true)
        check(queued.starts == 0, "queued system disconnect cannot be bypassed")
        queued.proxy.blocked = false
        queued.proxy.drain()
        check(queued.starts == 1 && queued.proxy.code == 1, "serial RPC observations release exactly one start")

        for finished in [false, true] {
            let restore = Client()
            restore.proxy.code = Client.State.connected.rawValue
            restore.proxy.stopPending = true
            restore.onDemandSettingsChanged()
            restore.prepareForForcedRestore()
            restore.gatewayTrustFailed = true
            _ = restore.connectWithStoredCredentials(manual: true)
            if finished { restore.forcedRestoreDone() } else { restore.forcedRestoreAbandoned() }
            check(restore.gatewayTrustFailed != finished, "only a completed manual restore clears the certificate error")
            check(restore.starts == 0, "forced restore forwards the service's raw state without declaring idle")
            restore.proxy.code = Client.State.disconnected.rawValue
            restore.refreshStatus()
            // The restore ran after the click and wins, as with 恢复网络 (§175).
            check(restore.starts == (finished ? 0 : 1), "a connect behind the dialog follows its cancellation, not its completion")
        }
        let delayed = Client()
        delayed.proxy.blocked = true
        var timers: [(Double, () -> Void)] = []
        delayed.onDemandDisconnect.schedule = { timers.append(($0, $1)) }
        delayed.onDemandSettingsChanged()
        _ = delayed.connectWithStoredCredentials(manual: true)
        timers.filter { $0.0 == 10 }.forEach { $0.1() }
        check(delayed.starts == 1, "bounded release reaches the production connection entry without status replies")
        delayed.proxy.blocked = false
        delayed.proxy.drain()
        delayed.proxy.replies.forEach { $0() }
        check(delayed.starts == 1, "late disconnect replies cannot start or stop the new session")

        let slow = Client()
        slow.proxy.code = Client.State.connected.rawValue
        slow.proxy.stopPending = true
        var deadlines: [() -> Void] = []
        slow.onDemandDisconnect.schedule = { seconds, done in if seconds < 10 { deadlines.append(done) } }
        slow.onDemandSettingsChanged()
        slow.proxy.replies.forEach { $0() }
        deadlines.forEach { $0() }
        DispatchQueue.main.timers.forEach { $0() }
        check(!slow.helperUnresponsive, "a logout still running before the 10 s limit does not claim a service failure")

        let readiness = Client()
        readiness.prepareGatewayWhileDirect()
        check(readiness.loginGatewayReadiness == .checking && readiness.loginGatewayReadiness.isBusy,
              "the passive check reports progress while the panel keeps its connect action")
        readiness.cachedReplies.removeFirst()(true)
        check(readiness.loginGatewayReadiness == .cached && readiness.loginGatewayReadiness.canConnect
              && readiness.holdReplies.isEmpty && readiness.loginPreparation.checks == 0,
              "verified cache makes the panel ready without preparing TLS")

        readiness.prepareGatewayWhileDirect()
        readiness.cachedReplies.removeFirst()(nil)
        check(readiness.loginGatewayReadiness == .networkUnknown && readiness.holdReplies.isEmpty,
              "missing cache reply does not become a cache miss or start preparation")
        readiness.prepareGatewayWhileDirect(retry: true)
        readiness.cachedReplies.removeFirst()(false)
        readiness.holdReplies.removeFirst()(nil)
        check(readiness.loginGatewayReadiness == .networkUnknown && readiness.loginPreparation.checks == 0,
              "unknown firewall status cannot start preparation")
        directRoute = false
        readiness.prepareGatewayWhileDirect(retry: true)
        readiness.cachedReplies.removeFirst()(false)
        readiness.holdReplies.removeFirst()(false)
        check(readiness.loginGatewayReadiness == .networkUnknown && readiness.loginPreparation.checks == 0,
              "a non-direct route cannot start preparation")
        directRoute = true
        readiness.prepareGatewayWhileDirect(retry: true)
        readiness.cachedReplies.removeFirst()(false)
        readiness.holdReplies.removeFirst()(false)
        check(readiness.loginGatewayReadiness == .preparing && readiness.loginPreparation.checks == 1,
              "a confirmed direct network begins one preparation")
        readiness.prepareGatewayWhileDirect()
        check(readiness.cachedReplies.isEmpty, "reopening while preparing does not submit another request")
        readiness.loginPreparation.phase = .ready
        readiness.loginPreparation.done?()
        check(readiness.loginGatewayReadiness == .candidate && readiness.loginGatewayReadiness.canConnect,
              "a fresh verified candidate makes the panel ready")
        readiness.loginPreparation.phase = .idle
        readiness.expireGatewayPreparation()
        check(readiness.loginGatewayReadiness == .idle, "expired candidate clears the ready state")

        readiness.prepareGatewayWhileDirect()
        readiness.cachedReplies.removeFirst()(false)
        readiness.holdReplies.removeFirst()(false)
        readiness.loginPreparation.phase = .certificateRejected
        readiness.loginPreparation.done?()
        check(readiness.loginGatewayReadiness == .certificateRejected && !readiness.loginGatewayReadiness.canConnect,
              "certificate rejection records its own reason without a usable address")
        readiness.prepareGatewayWhileDirect(retry: true)
        readiness.cachedReplies.removeFirst()(false)
        readiness.holdReplies.removeFirst()(false)
        readiness.loginPreparation.phase = .unavailable
        readiness.loginPreparation.done?()
        check(readiness.loginGatewayReadiness == .unavailable && !readiness.loginGatewayReadiness.canConnect,
              "a preparation timeout does not display a certificate error")

        readiness.prepareGatewayWhileDirect()
        let oldReply = readiness.cachedReplies.removeFirst()
        ProfileStore.profile.server = "vpn-b.example"
        readiness.prepareGatewayWhileDirect()
        oldReply(true)
        check(readiness.loginGatewayReadiness == .checking, "a late cache hit for the previous server is ignored")
        readiness.cachedReplies.removeFirst()(false)
        readiness.holdReplies.removeFirst()(false)
        let oldPreparation = readiness.loginPreparation.done
        readiness.resetGatewayPreparation()
        readiness.prepareGatewayWhileDirect()
        readiness.loginPreparation.phase = .ready
        oldPreparation?()
        check(readiness.loginGatewayReadiness == .checking, "a late TLS result from the previous request is ignored")
        readiness.resetGatewayPreparation()
        readiness.cachedReplies.removeFirst()(true)
        check(readiness.loginGatewayReadiness == .idle, "a cancelled request cannot change readiness")
        ProfileStore.profile = Profile()

        let joining = Client()
        joining.prepareGatewayWhileDirect()
        joining.cachedReplies.removeFirst()(false)
        joining.holdReplies.removeFirst()(false)
        let passiveCompletion = joining.loginPreparation.done
        joining.loginIntentActive = true
        var connectionResults: [LoginGatewayReadiness] = []
        let deadline = DispatchTime.now() + 3
        joining.prepareGatewayForConnection(deadline: deadline) { connectionResults.append($0) }
        joining.prepareGatewayForConnection(deadline: deadline) { connectionResults.append($0) }
        check(joining.loginPreparation.checks == 1 && joining.cachedReplies.isEmpty && joining.holdReplies.isEmpty,
              "the click joins the selected server check without repeating TLS or service queries")
        passiveCompletion?()
        check(connectionResults.isEmpty, "the original passive observer cannot start the connection")
        joining.loginPreparation.phase = .ready
        let joinedCompletion = joining.loginPreparation.done
        joinedCompletion?()
        joinedCompletion?()
        check(connectionResults == [.candidate], "joined preparation completes exactly once")

        let expired = Client()
        expired.loginIntentActive = true
        var expiredResult: LoginGatewayReadiness?
        expired.prepareGatewayForConnection(deadline: .now()) { expiredResult = $0 }
        check(expiredResult == .timedOut && expired.loginPreparation.checks == 0,
              "an exhausted connection deadline starts no TLS work")

        let heldConnection = Client()
        heldConnection.loginIntentActive = true
        heldConnection.networkHeld = true
        var heldResult: LoginGatewayReadiness?
        heldConnection.prepareGatewayForConnection(deadline: deadline) { heldResult = $0 }
        check(heldResult == .networkUnknown && heldConnection.loginPreparation.checks == 0,
              "a held connection cannot start preparing a gateway")

        let replacement = Client()
        replacement.loginIntentActive = true
        var replacementResults: [LoginGatewayReadiness] = []
        replacement.prepareGatewayForConnection(deadline: deadline) { replacementResults.append($0) }
        let replaced = replacement.loginPreparation.done
        ProfileStore.profile.server = "vpn-b.example"
        replacement.resetGatewayPreparation()
        replacement.prepareGatewayForConnection(deadline: deadline) { replacementResults.append($0) }
        replaced?()
        check(replacementResults.isEmpty, "a replaced server callback cannot continue the new connection")
        replacement.loginPreparation.phase = .certificateRejected
        replacement.loginPreparation.done?()
        check(replacementResults == [.certificateRejected], "only the current trust refusal reaches the common entry")
        ProfileStore.profile = Profile()

        for manual in [true, false] {
            let first = Client()
            first.exerciseCommonLogin = true
            first.proxy.cachedGateway = false
            if manual { _ = first.connectWithStoredCredentials(manual: true) }
            else {
                first.onDemand.configure(enabled: false, rules: [])
                first.onDemand.holdLaunch()
                first.onDemand.launchFinished(true)
            }
            check(first.proxy.opens == 1 && first.starts == 0 && first.loginPreparation.checks == 1,
                  "both entry points prepare exactly once after a service grant")
            _ = first.connectWithStoredCredentials(manual: manual)
            check(first.proxy.opens == 1 && first.loginProtectionNotice == ProtectedLoginNotice.preparingGateway,
                  "a repeated intent cannot extend the window")
            first.loginPreparation.phase = .ready
            first.loginPreparation.done?()
            check(first.proxy.finishPeers == ["192.0.2.7"] && first.starts == 1 && first.networkHeld,
                  "verified peer is consumed only after protection confirms")
        }
        for outcome in ["redirect", "ordinary", "cancel", "reject", "timeout", "held", "unknown"] {
            let direct = Client()
            direct.exerciseCommonLogin = true
            direct.onDemand.configure(enabled: false, rules: [])
            ProfileStore.settings.isDropProtectionOn = false
            _ = direct.connectWithStoredCredentials(manual: true)
            check(direct.starts == 0 && direct.holdReplies.count == 1 && direct.proxy.opens == 0,
                  "unprotected login checks the hold before starting the relay")
            direct.holdReplies.removeFirst()(outcome == "unknown" ? nil : outcome == "held")
            if outcome == "held" || outcome == "unknown" {
                check(direct.starts == 0 && direct.loginPreparation.checks == 0 && !direct.preparingEngine,
                      "no direct probe while network held or unknown")
                continue
            }
            let probe = direct.loginPreparation
            check(probe.directLogin && probe.checks == 1, "unprotected login probes once")
            let finish = probe.done
            if outcome == "cancel" { direct.disconnect() }
            probe.landing = outcome == "ordinary" ? nil : "node.example:8443"
            probe.phase = outcome == "reject" ? .certificateRejected : outcome == "timeout" ? .timedOut : .ready
            finish?()
            finish?()
            if outcome == "redirect" {
                check(direct.starts == 1 && direct.startedServer == probe.landing && direct.startedPeers == ["192.0.2.7"],
                      "verified node and peer reach the relay together once")
            } else if outcome == "ordinary" {
                check(direct.starts == 1 && direct.startedServer == ProfileStore.profile.server && direct.startedPeers == nil,
                      "ordinary server keeps its original resolver")
            } else {
                check(direct.starts == 0 && !direct.preparingEngine, "no login after cancellation or failed redirect")
            }
        }
        let wake = Client()
        wake.exerciseCommonLogin = true
        wake.proxy.cachedGateway = false
        wake.onDemand.configure(enabled: false, rules: [])
        _ = wake.connectWithStoredCredentials()
        check(wake.proxy.opens == 1 && wake.loginPreparation.checks == 0 && wake.starts == 0,
              "a non-launch automatic request never opens a direct lookup window")
        let failedJoin = Client()
        failedJoin.exerciseCommonLogin = true
        failedJoin.proxy.cachedGateway = false
        failedJoin.loginPreparationTarget = GatewayAddress(ProfileStore.profile.server)
        failedJoin.loginPreparationProfileName = ProfileStore.profile.server
        failedJoin.loginPreparation.phase = .preparing
        failedJoin.proxy.blocked = true
        _ = failedJoin.connectWithStoredCredentials(manual: true)
        failedJoin.loginPreparation.phase = .certificateRejected
        failedJoin.proxy.blocked = false
        failedJoin.proxy.drain()
        check(failedJoin.starts == 0 && failedJoin.loginPreparation.checks == 0 &&
              failedJoin.proxy.finishPeers == [""] && failedJoin.gatewayTrustFailed && failedJoin.rejectedLoginHeld,
              "rejection during the service round trip blocks without a second lookup")
        // §69.10: a service that does not answer in time (it just
        // started) is asked again twice; then the login stops, said plainly.
        let silent = Client()
        silent.exerciseCommonLogin = true
        silent.rpcSilent = true
        silent.onDemand.configure(enabled: false, rules: [])
        DispatchQueue.main.timers = []
        _ = silent.connectWithStoredCredentials(manual: true)
        check(silent.loginProtectionNotice == ProtectedLoginNotice.serviceSlowRetrying && silent.protectedLoginRetryPending
              && DispatchQueue.main.timers.count == 1 && silent.starts == 0 && !silent.networkHeld,
              "an unanswered protected login is retried, never logged in unprotected")
        for _ in 0..<3 {
            let due = DispatchQueue.main.timers
            DispatchQueue.main.timers = []
            due.forEach { $0() }
        }
        check(silent.loginProtectionNotice == ProtectedLoginNotice.serviceDidNotAnswer && !silent.protectedLoginRetryPending
              && silent.starts == 0 && !silent.networkHeld && DispatchQueue.main.timers.isEmpty,
              "after two retries the login stops with a plain reason")
        silent.rpcSilent = false
        _ = silent.connectWithStoredCredentials(manual: true)
        check(silent.starts == 1 && silent.networkHeld, "turning it on again logs in once the service answers")
        func tick() {
            let due = DispatchQueue.main.timers
            DispatchQueue.main.timers = []
            due.forEach { $0() }
        }
        for (lateService, lateNetwork) in [(true, false), (false, true), (true, true)] {
            let launch = Client()
            launch.onDemand.configure(enabled: false, rules: [])
            launch.exerciseCommonLogin = true
            launch.rpcSilent = lateService
            PhysicalNetwork.available = !lateNetwork
            DispatchQueue.main.timers = []
            launch.onDemand.holdLaunch()
            launch.onDemand.launchFinished(true)
            if lateService {
                for _ in 0..<4 { tick() }
                check(launch.pendingProtectedStart == nil && launch.protectedLoginRetryPending
                      && launch.starts == 0 && !launch.networkHeld, "launch outlasts the manual XPC retry budget")
                launch.rpcSilent = false
                tick()
            }
            if lateNetwork {
                check(launch.networkHeld && launch.proxy.held && launch.starts == 0
                      && launch.loginProtectionNotice == ProtectedLoginNotice.waitingForPhysicalNetwork,
                      "App holds instead of starting the engine before DHCP")
                for _ in 0..<3 { tick() }
                check(launch.proxy.opens == 1 && launch.proxy.held, "offline timers leave the hold untouched")
                // App sees a route, but configd loses it while the RPC is queued.
                launch.proxy.blocked = true
                PhysicalNetwork.available = true
                launch.protectedLoginPathChanged()
                PhysicalNetwork.available = false
                launch.proxy.blocked = false
                launch.proxy.drain()
                check(launch.starts == 0 && launch.proxy.held, "route flapping cannot start the engine")
                PhysicalNetwork.available = true
                launch.protectedLoginPathChanged()
                launch.protectedLoginPathChanged()
            }
            launch.watchLogin("stopped") // The engine answered; only retry callbacks could be left.
            tick() // Any superseded retry callback must have been cancelled.
            check(launch.networkHeld && launch.starts == 1 && !launch.protectedLoginRetryPending,
                  "restoring prerequisites starts exactly one protected login (lateService=\(lateService), lateNetwork=\(lateNetwork), starts=\(launch.starts), pending=\(launch.protectedLoginRetryPending), held=\(launch.networkHeld), opens=\(launch.proxy.opens), notice=\(launch.loginProtectionNotice ?? "none"))")
        }
        let stoppedLaunch = Client()
        stoppedLaunch.onDemand.configure(enabled: false, rules: [])
        stoppedLaunch.exerciseCommonLogin = true
        PhysicalNetwork.available = false
        DispatchQueue.main.timers = []
        stoppedLaunch.onDemand.holdLaunch()
        stoppedLaunch.onDemand.launchFinished(true)
        stoppedLaunch.disconnectByUser()
        PhysicalNetwork.available = true
        stoppedLaunch.protectedLoginPathChanged()
        tick()
        check(stoppedLaunch.starts == 0 && !stoppedLaunch.proxy.held && !stoppedLaunch.protectedLoginRetryPending,
              "disconnect cancels a waiting launch, including late network and timer callbacks")
        // Low item 6 (DESIGN §154.5): drop protection OFF + on-demand OFF +
        // auto-connect at launch while offline must wait for the physical
        // network without holding PF, then connect once network returns; user
        // disconnect cancels the wait.
        let directOffline = Client()
        ProfileStore.settings.isDropProtectionOn = false
        directOffline.onDemand.configure(enabled: false, rules: [])
        directOffline.exerciseCommonLogin = true
        PhysicalNetwork.available = false
        DispatchQueue.main.timers = []
        directOffline.onDemand.holdLaunch()
        directOffline.onDemand.launchFinished(true)
        check(directOffline.starts == 0 && !directOffline.networkHeld && !directOffline.proxy.held
              && directOffline.protectedLoginRetryPending && directOffline.holdReplies.isEmpty,
              "unprotected offline launch waits for physical network without holding PF")
        for _ in 0..<2 { tick() }
        check(directOffline.starts == 0 && directOffline.protectedLoginRetryPending,
              "unprotected offline launch stays waiting while still offline")
        PhysicalNetwork.available = true
        directOffline.protectedLoginPathChanged()
        check(directOffline.holdReplies.count == 1 && !directOffline.protectedLoginRetryPending,
              "network return wakes unprotected launch into normal direct preparation")
        directOffline.holdReplies.removeFirst()(false)
        directOffline.loginPreparation.phase = .ready
        directOffline.loginPreparation.landing = nil
        directOffline.loginPreparation.done?()
        tick()
        check(directOffline.starts == 1 && !directOffline.networkHeld,
              "unprotected offline launch connects once network returns")
        let directCancelled = Client()
        ProfileStore.settings.isDropProtectionOn = false
        directCancelled.onDemand.configure(enabled: false, rules: [])
        directCancelled.exerciseCommonLogin = true
        PhysicalNetwork.available = false
        DispatchQueue.main.timers = []
        directCancelled.onDemand.holdLaunch()
        directCancelled.onDemand.launchFinished(true)
        directCancelled.disconnectByUser()
        PhysicalNetwork.available = true
        directCancelled.protectedLoginPathChanged()
        tick()
        check(directCancelled.starts == 0 && !directCancelled.protectedLoginRetryPending,
              "disconnect cancels waiting unprotected launch")
        ProfileStore.settings.isDropProtectionOn = true
        let manualOffline = Client()
        manualOffline.exerciseCommonLogin = true
        PhysicalNetwork.available = false
        _ = manualOffline.connectWithStoredCredentials(manual: true)
        PhysicalNetwork.available = true
        check(manualOffline.starts == 0 && manualOffline.networkHeld && !manualOffline.protectedLoginRetryPending,
              "a manually started offline login stays protected and reports why it stopped")
        // §69.18: a login that holds the network but whose engine never
        // starts (after the 2026-11-26 update) is started again with the
        // hold kept; after two fresh starts it stops and says why.
        let stuck = Client()
        stuck.exerciseCommonLogin = true
        stuck.onDemand.configure(enabled: false, rules: [])
        DispatchQueue.main.timers = []
        RelayLog.lines = []
        _ = stuck.connectWithStoredCredentials(manual: true)
        check(stuck.starts == 1 && stuck.networkHeld && DispatchQueue.main.timers.count == 1
              && RelayLog.lines == ["login: network held, preparing the relay"],
              "a login that holds the network is watched and logged")
        for round in 1...2 {
            let due = DispatchQueue.main.timers
            DispatchQueue.main.timers = []
            due.forEach { $0() }
            check(stuck.starts == round + 1 && stuck.networkHeld && stuck.loginProtectionNotice == "网络已拦截，正在连接 Cisco",
                  "a stuck login starts again with the network still held (\(round))")
        }
        let last = DispatchQueue.main.timers
        DispatchQueue.main.timers = []
        last.forEach { $0() }
        check(stuck.starts == 3 && stuck.networkHeld && stuck.loginProtectionNotice?.hasPrefix("没能开始登录") == true
              && DispatchQueue.main.timers.isEmpty,
              "after two fresh starts the login stops, still held, and says why")
        // §132: a second step failed on the very first login. The service has
        // no saved address and the held network allows no lookup; the address
        // that login just used gets the next one through, the hold kept.
        for (asked, starts) in [(true, 2), (false, 1)] {
            let again = Client()
            again.exerciseCommonLogin = true
            again.onDemand.configure(enabled: false, rules: [])
            DispatchQueue.main.timers = []
            _ = again.connectWithStoredCredentials(manual: true)
            check(again.starts == 1 && again.networkHeld, "the first login holds the network")
            if asked { again.reachedGateway.confirm() }
            again.loginIntentActive = false
            again.proxy.cachedGateway = false
            again.proxy.held = true
            _ = again.connectWithStoredCredentials(manual: true)
            check(again.starts == starts && again.networkHeld,
                  "signing in again with the network held (gateway asked for the second step: \(asked), starts=\(again.starts))")
            again.disconnect()
        }
        let failing = Client()
        failing.exerciseCommonLogin = true
        failing.onDemand.configure(enabled: false, rules: [])
        DispatchQueue.main.timers = []
        _ = failing.connectWithStoredCredentials(manual: true)
        failing.loginStepFailed("后台服务没有接受连接请求", kind: .serviceUnavailable)
        check(failing.starts == 2 && failing.networkHeld, "a failed step starts again at once")
        failing.disconnect()
        let after = DispatchQueue.main.timers
        DispatchQueue.main.timers = []
        after.forEach { $0() }
        check(failing.starts == 2, "a stop ends the watch: no start after it")
        let moved = Client()
        moved.exerciseCommonLogin = true
        moved.onDemand.configure(enabled: false, rules: [])
        DispatchQueue.main.timers = []
        _ = moved.connectWithStoredCredentials(manual: true)
        moved.loginIntentActive = false
        let quiet = DispatchQueue.main.timers
        DispatchQueue.main.timers = []
        quiet.forEach { $0() }
        check(moved.starts == 1 && DispatchQueue.main.timers.isEmpty, "a login no longer waiting is left alone")
        let restored = Client()
        restored.exerciseCommonLogin = true
        restored.proxy.cachedGateway = false
        _ = restored.connectWithStoredCredentials(manual: true)
        let late = restored.loginPreparation.done
        restored.disconnectByUser()
        late?()
        check(restored.starts == 0 && restored.proxy.finishPeers.isEmpty,
              "manual disconnect discards a late preparation result")
        let editor = RuleEditor()
        editor.fillCurrentNetwork()
        let monitor = NWPathMonitor.latest!
        monitor.pathUpdateHandler?(0)
        check(editor.rule.network == "wired" && editor.ssids == "Custom" && !NetworkFacts.authorizationRequested,
              "production fill keeps explicit network and SSID input without requesting authorization")
        check(editor.domains == "Corp.Example.COM, example.net" && editor.servers == "192.0.2.54, 192.0.2.53"
              && monitor.cancelled && editor.fillMonitor == nil && !editor.filling,
              "production fill merges facts and disposes the one-shot monitor")
        editor.fillCurrentNetwork()
        let lateFill = NWPathMonitor.latest!.pathUpdateHandler
        editor.stopFill()
        editor.domains = "custom.example"
        lateFill?(0)
        check(editor.domains == "custom.example", "cancelled editor rejects late network facts")

        let view = ViewLifecycle()
        let probe = view.testProbe!
        view.disappear()
        check(!view.testing && probe.cancelled && view.testProbe == nil && view.testMonitor == nil,
              "production settings disappearance cancels resources and restores test button")

        // F-09: saving credentials while connected pushes the new password/Group/cert
        // to the running session without disconnecting; saving with nothing changed
        // does not reconnect, and saving while disconnected never starts a connection.
        let credClient = Client()
        credClient.state = .disconnected
        credClient.applyCredentialsToRunningSession(certificateChanged: false)
        check(credClient.liveConnectCalls.isEmpty && credClient.liveOwnStarts.isEmpty,
              "saving credentials while disconnected never starts a connection")
        credClient.state = .connected
        credClient.activeConnectionServer = "vpn-a.example"
        credClient.activeConnectionProfileServer = "vpn-a.example"
        credClient.activeConnectionCredentials = Client.AppliedCredentials(
            server: "vpn-a.example", group: "", username: "fixture-user",
            passwordDigest: Client.credentialDigest("secret-1"))
        // Saving with identical password/Group/username must be a no-op (no reconnect).
        credClient.applyCredentialsToRunningSession(certificateChanged: false)
        check(credClient.liveConnectCalls.isEmpty && credClient.liveOwnStarts.isEmpty,
              "saving unchanged credentials while connected does not reconnect")
        // Picking the exact same certificate digest already in use must not rebuild the relay.
        Relay.selectedDigest = "cert-a"
        credClient.applyCredentialsToRunningSession(certificateChanged: true)
        check(credClient.liveConnectCalls.isEmpty && credClient.liveOwnStarts.isEmpty,
              "selecting the same active certificate does not rebuild the relay")
        // Rotating password or Group hands the updated credentials to the running session.
        credClient.storedPasswordValue = "rotated-pass"
        ProfileStore.profile.group = "staff"
        credClient.applyCredentialsToRunningSession(certificateChanged: false)
        check(credClient.liveConnectCalls.count == 1
              && credClient.liveConnectCalls[0].password == "rotated-pass"
              && credClient.liveConnectCalls[0].group == "staff"
              && credClient.proxy.calls.filter({ $0 == "disconnect" }).isEmpty,
              "saving password/Group while connected hands new credentials straight to running session")
        // Switching to a different certificate rebuilds the relay with the active gateway peer.
        Relay.selectedDigest = "cert-b"
        credClient.applyCredentialsToRunningSession(certificateChanged: true)
        check(credClient.liveOwnStarts.count == 1 && credClient.liveOwnStarts[0].peers == ["192.0.2.7"],
              "changing to a different login certificate while connected rebuilds relay using the active gateway peer")
        Relay.selectedExists = false
        ProfileStore.settings.clientCertificate = "missing-digest"
        credClient.applyCredentialsToRunningSession(certificateChanged: true)
        check(credClient.liveOwnStarts.count == 1 && credClient.proxy.calls.filter({ $0 == "disconnect" }).isEmpty,
              "missing manual certificate keeps the running connection up")
        Relay.selectedExists = true
        Relay.selectedDigest = "cert-a"
        ProfileStore.settings.clientCertificate = nil
        ProfileStore.profile.group = ""

        // §141: turning drop protection off while connecting/reconnecting must
        // refresh networkHeld immediately instead of leaving it stuck true.
        for activeState in [Client.State.connecting, Client.State.reconnecting] {
            let holdClient = Client()
            holdClient.state = activeState
            holdClient.networkHeld = true
            holdClient.proxy.ownHoldReplies = []
            holdClient.refreshHeld()
            check(holdClient.proxy.ownHoldReplies.count == 1,
                  "refreshHeld queries own protection hold while \(activeState)")
            holdClient.proxy.ownHoldReplies.removeFirst()(false)
            check(!holdClient.networkHeld,
                  "refreshHeld clears networkHeld while \(activeState) once helper releases PF")
        }

        // R2-12C (§153.2): prepareForNetworkReset must NOT persist paused proxies
        // or disabled egress before the admin password dialog succeeds; only
        // networkResetFinished writes them and clears helperUnresponsive /
        // awaitingRestartRecovery; forcedRestoreDone also pushes direct domains.
        let savedBeforeReset = ProfileStore.settings
        let resetClient = Client()
        ProfileStore.settings = Settings(
            onDemandEnabled: true, onDemandRules: [], isDropProtectionOn: true,
            activeProxyRoutes: ["proxy-1"], proxiesPaused: false,
            egressProtection: .init(enabled: true))
        ProfileStore.saveCount = 0
        ProfileStore.lastUpdatingEgress = false
        resetClient.state = .connected
        resetClient.proxy.code = 4
        resetClient.helperUnresponsive = true
        resetClient.awaitingRestartRecovery = true
        resetClient.proxyOnlyRunning = true
        resetClient.prepareForNetworkReset()
        check(resetClient.resettingNetwork, "prepareForNetworkReset marks resettingNetwork")
        check(ProfileStore.saveCount == 0 && !ProfileStore.settings.proxiesPaused
              && ProfileStore.settings.egressProtection?.enabled == true,
              "prepareForNetworkReset must not write paused proxies or disabled egress before admin password")
        check(resetClient.proxy.calls.filter({ $0 == "disconnect" }).isEmpty,
              "prepareForNetworkReset must not tear down the active session before admin password")
        resetClient.networkResetCancelled()
        check(!resetClient.resettingNetwork && ProfileStore.saveCount == 0
              && !ProfileStore.settings.proxiesPaused
              && ProfileStore.settings.egressProtection?.enabled == true,
              "networkResetCancelled restores resettingNetwork without touching settings or active session")
        resetClient.prepareForNetworkReset()
        resetClient.networkResetFinished()
        check(!resetClient.resettingNetwork && !resetClient.helperUnresponsive
              && !resetClient.awaitingRestartRecovery && !resetClient.proxyOnlyRunning,
              "networkResetFinished clears resettingNetwork, helperUnresponsive, awaitingRestartRecovery and proxyOnlyRunning")
        check(ProfileStore.saveCount == 1 && ProfileStore.lastUpdatingEgress
              && ProfileStore.settings.proxiesPaused
              && ProfileStore.settings.egressProtection?.enabled == false,
              "networkResetFinished persists paused proxies and disabled egress once reset actually ran")
        check(resetClient.directDomainPushes == 1,
              "networkResetFinished pushes direct domains to reloaded service")

        let forcedClient = Client()
        forcedClient.helperUnresponsive = true
        forcedClient.awaitingRestartRecovery = true
        forcedClient.resettingNetwork = true
        forcedClient.forcedRestoreDone()
        check(!forcedClient.helperUnresponsive && !forcedClient.awaitingRestartRecovery && !forcedClient.resettingNetwork,
              "forcedRestoreDone clears recovery flags")
        check(forcedClient.directDomainPushes == 1,
              "forcedRestoreDone pushes direct domains to reloaded service")
        ProfileStore.settings = savedBeforeReset

        // R2-11C (§153.3): when the background service crashes while disconnected
        // (e.g. proxy-only or held), scheduleRestartRecovery(wasActive: false)
        // must retry past the first 2 s timeout until the service comes back,
        // push direct domains (re-arming proxy-only/egress), and NEVER connect VPN.
        DispatchQueue.main.timers = []
        let crashedIdle = Client()
        crashedIdle.state = .disconnected
        crashedIdle.helperAvailable = false
        crashedIdle.proxy.blocked = true
        crashedIdle.proxy.code = Client.State.disconnected.rawValue
        crashedIdle.scheduleRestartRecovery(wasActive: false)
        DispatchQueue.main.pass(2)  // attempt 0 fires getStatus (blocked)
        DispatchQueue.main.pass(3)  // attempt 0 ask(within: 3) times out -> nil
        check(!crashedIdle.helperAvailable && crashedIdle.directDomainPushes == 0,
              "disconnected restart recovery still waiting after first timeout")
        DispatchQueue.main.pass(2)  // +5 s after attempt 0 schedules attempt 1
        crashedIdle.proxy.blocked = false
        DispatchQueue.main.pass(2)  // attempt 1 fires getStatus -> succeeds
        check(crashedIdle.helperAvailable && crashedIdle.directDomainPushes == 1
              && crashedIdle.starts == 0 && !crashedIdle.awaitingRestartRecovery,
              "disconnected restart recovery retries until service answers, pushes rules, and never connects VPN")
        // Exhausting all 6 attempts when the service never returns stops cleanly.
        DispatchQueue.main.timers = []
        let deadService = Client()
        deadService.state = .disconnected
        deadService.helperAvailable = false
        deadService.proxy.blocked = true
        deadService.scheduleRestartRecovery(wasActive: false)
        for _ in 0..<6 {
            DispatchQueue.main.pass(2)
            DispatchQueue.main.pass(3)
            DispatchQueue.main.pass(2)
        }
        check(!deadService.helperAvailable && !deadService.restartRecoveryPending && DispatchQueue.main.timers.isEmpty,
              "disconnected restart recovery stops after bounded retries when service stays down")

        // CHAOS-01 (seed=20261230): service restarts while VPN was active ->
        // recoverAfterInterruption sets state = .reconnecting and starts an
        // automatic protected login -> physical network is momentarily missing
        // while the restarted service undoes the old route ledger -> network
        // recovers immediately afterwards with ZERO NWPathMonitor callbacks.
        // The bounded fallback timer MUST reconnect within seconds instead of
        // cancelling the retry on `state != .disconnected` and stranding PF held.
        DispatchQueue.main.timers = []
        let restartProtected = Client()
        restartProtected.onDemand.configure(enabled: false, rules: [])
        restartProtected.exerciseCommonLogin = true
        restartProtected.state = .connected
        restartProtected.networkHeld = true
        restartProtected.awaitingRestartRecovery = true
        restartProtected.proxy.code = Client.State.disconnected.rawValue
        PhysicalNetwork.available = false
        restartProtected.scheduleRestartRecovery(wasActive: true)
        DispatchQueue.main.pass(2)  // recoverAfterInterruption -> .reconnecting + requestProtectedLogin -> physicalNetworkUnavailable
        check(restartProtected.state == .reconnecting && restartProtected.networkHeld
              && restartProtected.loginProtectionNotice == ProtectedLoginNotice.waitingForPhysicalNetwork
              && restartProtected.protectedLoginRetryPending,
              "service restart with transient offline enters network wait while keeping state=.reconnecting and PF held")
        // Network recovers WITHOUT any protectedLoginPathChanged() notification!
        PhysicalNetwork.available = true
        DispatchQueue.main.pass(2)
        check(restartProtected.starts == 1 && restartProtected.networkHeld
              && !restartProtected.protectedLoginRetryPending
              && restartProtected.loginProtectionNotice == "网络已拦截，正在连接 Cisco",
              "service restart network wait must auto-reconnect via bounded timer without NWPathMonitor callback (starts=\(restartProtected.starts), pending=\(restartProtected.protectedLoginRetryPending), notice=\(restartProtected.loginProtectionNotice ?? "none"))")

        // Arm-then-recheck window: Helper saw offline while XPC was in flight,
        // physical network ALREADY recovered before App armed wait, and no
        // further NWPathMonitor callback ever arrives -> prompt recheck within 1 s.
        DispatchQueue.main.timers = []
        let racedRestart = Client()
        racedRestart.onDemand.configure(enabled: false, rules: [])
        racedRestart.exerciseCommonLogin = true
        racedRestart.state = .connected
        racedRestart.networkHeld = true
        racedRestart.awaitingRestartRecovery = true
        racedRestart.proxy.code = Client.State.disconnected.rawValue
        PhysicalNetwork.available = true
        racedRestart.proxy.forceOfflineOnce = true
        racedRestart.scheduleRestartRecovery(wasActive: true)
        DispatchQueue.main.pass(2)  // Helper saw transient offline; by arm time PhysicalNetwork.available is ALREADY true
        check(racedRestart.state == .reconnecting && racedRestart.protectedLoginRetryPending,
              "raced restart entered network wait even though network recovered during XPC")
        // ZERO NWPathMonitor callbacks: prompt post-arm recheck recovers within 1 s (before 1.5 s backoff).
        DispatchQueue.main.pass(1)
        check(racedRestart.starts == 1 && !racedRestart.protectedLoginRetryPending,
              "raced restart recovers promptly via post-arm recheck without path callback (starts=\(racedRestart.starts))")

        // Backed-off automatic wait: multiple offline ticks push backoff past 1.5 s,
        // then network recovers with NO NWPathMonitor callback -> still reconnects.
        DispatchQueue.main.timers = []
        let armRace = Client()
        armRace.onDemand.configure(enabled: false, rules: [])
        armRace.exerciseCommonLogin = true
        armRace.state = .connected
        armRace.networkHeld = true
        armRace.awaitingRestartRecovery = true
        armRace.proxy.code = Client.State.disconnected.rawValue
        PhysicalNetwork.available = false
        armRace.scheduleRestartRecovery(wasActive: true)
        DispatchQueue.main.pass(2)
        // Simulate multiple prior offline ticks so backoff has grown beyond 1.5 s (now 3 s -> 6 s).
        DispatchQueue.main.pass(2)
        DispatchQueue.main.pass(4)
        check(armRace.starts == 0 && armRace.protectedLoginRetryPending,
              "still waiting while physical network stays down")
        // Now network recovers with NO NWPathMonitor callback; bounded timer catches it.
        PhysicalNetwork.available = true
        DispatchQueue.main.pass(6)
        check(armRace.starts == 1 && !armRace.protectedLoginRetryPending,
              "backed-off wait still reconnects via bounded timer with zero path callbacks")

        // Service restart with drop protection OFF + transient offline -> recovers
        // without NWPathMonitor callback.
        DispatchQueue.main.timers = []
        ProfileStore.settings.isDropProtectionOn = false
        let restartUnprotected = Client()
        restartUnprotected.onDemand.configure(enabled: false, rules: [])
        restartUnprotected.exerciseCommonLogin = true
        restartUnprotected.state = .connected
        restartUnprotected.awaitingRestartRecovery = true
        restartUnprotected.proxy.code = Client.State.disconnected.rawValue
        PhysicalNetwork.available = false
        restartUnprotected.scheduleRestartRecovery(wasActive: true)
        DispatchQueue.main.pass(2)
        check(restartUnprotected.state == .reconnecting && restartUnprotected.protectedLoginRetryPending,
              "unprotected service restart waits for network while state=.reconnecting")
        PhysicalNetwork.available = true
        DispatchQueue.main.pass(2)
        check(restartUnprotected.starts == 1 && !restartUnprotected.protectedLoginRetryPending,
              "unprotected service restart reconnects via bounded timer without path callbacks (starts=\(restartUnprotected.starts))")

        // Unprotected launch while offline -> network recovers with ZERO NWPathMonitor callback.
        DispatchQueue.main.timers = []
        let launchUnprotectedSilent = Client()
        launchUnprotectedSilent.onDemand.configure(enabled: false, rules: [])
        launchUnprotectedSilent.exerciseCommonLogin = true
        PhysicalNetwork.available = false
        launchUnprotectedSilent.onDemand.holdLaunch()
        launchUnprotectedSilent.onDemand.launchFinished(true)
        check(launchUnprotectedSilent.protectedLoginRetryPending && launchUnprotectedSilent.starts == 0,
              "unprotected launch waits when offline")
        PhysicalNetwork.available = true
        DispatchQueue.main.pass(2)
        check(launchUnprotectedSilent.holdReplies.count == 1 && !launchUnprotectedSilent.protectedLoginRetryPending,
              "unprotected launch reconnects via bounded timer even with zero path callbacks")
        ProfileStore.settings.isDropProtectionOn = true
        PhysicalNetwork.available = true

        // R5-2: manual connect to an uncached server while the previous engine is
        // still stopping waits on its own 1 s / 10 s stop-wait budget (separate from
        // the 3 s service-unresponsive budget).
        // Case 1: old engine takes 4.5 s to finish stopping -> auto-connects past 3 s.
        DispatchQueue.main.timers = []
        let stopWait45 = Client()
        stopWait45.onDemand.configure(enabled: false, rules: [])
        stopWait45.exerciseCommonLogin = true
        stopWait45.proxy.cachedGateway = false
        stopWait45.proxy.stoppingPrevious = true
        _ = stopWait45.connectWithStoredCredentials(manual: true)
        check(stopWait45.loginProtectionNotice == ProtectedLoginNotice.previousSessionStopping
              && stopWait45.protectedLoginRetryPending && !stopWait45.networkHeld && stopWait45.starts == 0,
              "R5-2: stopping previous engine shows dedicated notice and arms 1 s stop-wait")
        // Pass 4 full seconds (past the 3 s service-slow budget): must still be waiting every 1 s.
        for sec in 1...4 {
            check(DispatchQueue.main.delays == [1.0],
                  "R5-2: stop-wait retry delay is 1 s at step \(sec) (got \(DispatchQueue.main.delays))")
            DispatchQueue.main.pass(1)
            check(stopWait45.loginProtectionNotice == ProtectedLoginNotice.previousSessionStopping
                  && stopWait45.protectedLoginRetryPending && stopWait45.starts == 0,
                  "R5-2: still waiting cleanly at \(sec) s without hitting 3 s service timeout")
        }
        // At 4.5 s old engine finishes stopping -> immediate wake continues login at once.
        stopWait45.proxy.stoppingPrevious = false
        stopWait45.protectedLoginPreviousStopFinished()
        check(stopWait45.loginProtectionNotice == ProtectedLoginNotice.preparingGateway
              && stopWait45.loginPreparation.phase == .preparing,
              "R5-2: 4.5 s teardown finish wakes stop-wait immediately into direct prep")
        stopWait45.loginPreparation.phase = .ready
        stopWait45.loginPreparation.done?()
        check(stopWait45.starts == 1 && !stopWait45.protectedLoginRetryPending
              && stopWait45.startedPeers == ["192.0.2.7"],
              "R5-2: 4.5 s teardown finish completes login automatically (starts=\(stopWait45.starts))")

        // Case 1b: even without an immediate push, 1 s poll picks up teardown completion at 5 s.
        DispatchQueue.main.timers = []
        let stopWaitPoll = Client()
        stopWaitPoll.onDemand.configure(enabled: false, rules: [])
        stopWaitPoll.exerciseCommonLogin = true
        stopWaitPoll.proxy.cachedGateway = false
        stopWaitPoll.proxy.stoppingPrevious = true
        _ = stopWaitPoll.connectWithStoredCredentials(manual: true)
        for _ in 1...4 { DispatchQueue.main.pass(1) }
        stopWaitPoll.proxy.stoppingPrevious = false
        DispatchQueue.main.pass(1)
        check(stopWaitPoll.loginProtectionNotice == ProtectedLoginNotice.preparingGateway
              && stopWaitPoll.loginPreparation.phase == .preparing,
              "R5-2: 1 s timer backstop enters direct prep after 4.5 s teardown without push")
        stopWaitPoll.loginPreparation.phase = .ready
        stopWaitPoll.loginPreparation.done?()
        check(stopWaitPoll.starts == 1 && !stopWaitPoll.protectedLoginRetryPending
              && stopWaitPoll.startedPeers == ["192.0.2.7"],
              "R5-2: 1 s timer backstop connects after 4.5 s teardown without push")

        // Case 2: old engine never stops -> times out after 10 s with previousSessionDidNotStop mentioning 恢复网络.
        DispatchQueue.main.timers = []
        let stopStuck = Client()
        stopStuck.onDemand.configure(enabled: false, rules: [])
        stopStuck.exerciseCommonLogin = true
        stopStuck.proxy.cachedGateway = false
        stopStuck.proxy.stoppingPrevious = true
        _ = stopStuck.connectWithStoredCredentials(manual: true)
        for sec in 1...9 {
            DispatchQueue.main.pass(1)
            check(stopStuck.protectedLoginRetryPending
                  && stopStuck.loginProtectionNotice == ProtectedLoginNotice.previousSessionStopping,
                  "R5-2: stuck stop keeps waiting through \(sec) s")
        }
        DispatchQueue.main.pass(1)
        check(!stopStuck.protectedLoginRetryPending && stopStuck.starts == 0 && !stopStuck.networkHeld
              && stopStuck.loginProtectionNotice == ProtectedLoginNotice.previousSessionDidNotStop
              && (stopStuck.loginProtectionNotice?.contains("恢复网络") ?? false)
              && DispatchQueue.main.timers.isEmpty,
              "R5-2: after 10 s reports previousSessionDidNotStop with 恢复网络 exit (got '\(stopStuck.loginProtectionNotice ?? "nil")')")

        // Case 3: clicking disconnect while waiting cancels immediately.
        DispatchQueue.main.timers = []
        let stopCancel = Client()
        stopCancel.onDemand.configure(enabled: false, rules: [])
        stopCancel.exerciseCommonLogin = true
        stopCancel.proxy.cachedGateway = false
        stopCancel.proxy.stoppingPrevious = true
        _ = stopCancel.connectWithStoredCredentials(manual: true)
        DispatchQueue.main.pass(1)
        let opensBeforeCancel = stopCancel.proxy.opens
        stopCancel.disconnect()
        check(!stopCancel.protectedLoginRetryPending && stopCancel.loginProtectionNotice == nil
              && stopCancel.wakeProtectedLoginForPreviousStop == nil,
              "R5-2: disconnect cancels stop-wait immediately")
        stopCancel.proxy.stoppingPrevious = false
        stopCancel.protectedLoginPreviousStopFinished()
        DispatchQueue.main.pass(10)
        check(stopCancel.proxy.opens == opensBeforeCancel && stopCancel.starts == 0,
              "R5-2: cancelled stop-wait never fires later")

        // §160 (fix-relay-once): single-flight login preparation coalesces overlapping
        // connects during direct/protected continueStoredConnection while preparingEngine
        // is still true, supersedes when protection mode flips, and resets cleanly on disconnect.
        DispatchQueue.main.timers = []
        let overlapUnprotected = Client()
        ProfileStore.settings.isDropProtectionOn = false
        overlapUnprotected.onDemand.configure(enabled: false, rules: [])
        overlapUnprotected.exerciseCommonLogin = true
        overlapUnprotected.holdPreparingEngine = true
        _ = overlapUnprotected.connectWithStoredCredentials(manual: true)
        check(overlapUnprotected.holdReplies.count == 1 && overlapUnprotected.preparingEngine,
              "§160: first unprotected connect starts direct login preparation")
        // Second trigger while direct probe is still running coalesces.
        _ = overlapUnprotected.connectWithStoredCredentials(manual: false)
        check(overlapUnprotected.holdReplies.count == 1 && overlapUnprotected.starts == 0,
              "§160: second connect during direct login probe coalesces")
        // Finish direct probe: loginPreparationForConnection becomes nil, preparingEngine stays true.
        overlapUnprotected.loginPreparation.phase = .ready
        overlapUnprotected.holdReplies.removeFirst()(false)
        check(overlapUnprotected.loginPreparationForConnection == nil
              && overlapUnprotected.preparingEngine && overlapUnprotected.starts == 1,
              "§160: direct probe finished into continueStoredConnection with preparingEngine=true")
        // Second trigger while continueStoredConnection / prepareRelay is still in flight must NOT start a second login.
        _ = overlapUnprotected.connectWithStoredCredentials(manual: true)
        check(overlapUnprotected.starts == 1 && overlapUnprotected.holdReplies.isEmpty,
              "§160: second unprotected connect during prepareRelay coalesces instead of launching a second relay (starts=\(overlapUnprotected.starts))")
        // Flipping drop protection ON mid-unprotected-preparation supersedes cleanly into protected login.
        ProfileStore.settings.isDropProtectionOn = true
        overlapUnprotected.proxy.cachedGateway = true
        _ = overlapUnprotected.connectWithStoredCredentials(manual: false)
        check(overlapUnprotected.starts == 2 && overlapUnprotected.proxy.opens == 1,
              "§160: enabling drop protection mid-unprotected-preparation supersedes with protected login (starts=\(overlapUnprotected.starts))")

        // Protected mode: after finishProtectedLogin clears pendingProtectedStart while
        // preparingEngine is still true (keychain / prepareRelay), a second connect coalesces.
        DispatchQueue.main.timers = []
        ProfileStore.settings.isDropProtectionOn = true
        let overlapProtected = Client()
        overlapProtected.onDemand.configure(enabled: false, rules: [])
        overlapProtected.exerciseCommonLogin = true
        overlapProtected.holdPreparingEngine = true
        overlapProtected.proxy.cachedGateway = true
        _ = overlapProtected.connectWithStoredCredentials(manual: true)
        check(overlapProtected.pendingProtectedStart == nil
              && overlapProtected.preparingEngine && overlapProtected.starts == 1,
              "§160: first protected connect entered continueStoredConnection")
        _ = overlapProtected.connectWithStoredCredentials(manual: true)
        check(overlapProtected.starts == 1 && overlapProtected.proxy.opens == 1,
              "§160: second protected connect during prepareRelay coalesces (starts=\(overlapProtected.starts), opens=\(overlapProtected.proxy.opens))")
        // Disconnect while preparing clears in-flight state so immediate reconnect starts cleanly.
        overlapProtected.disconnect()
        check(!overlapProtected.preparingEngine && overlapProtected.activePreparationKey == nil,
              "§160: disconnect clears preparingEngine and activePreparationKey")
        _ = overlapProtected.connectWithStoredCredentials(manual: true)
        check(overlapProtected.starts == 2 && overlapProtected.proxy.opens == 2,
              "§160: immediate reconnect after disconnect starts cleanly (starts=\(overlapProtected.starts))")

        // §173: the service restarts under a live session, the network is not
        // back yet, and the user turns drop protection off (CHAOS-01 seed 20270203).
        func setProtection(_ client: Client, _ on: Bool) {
            ProfileStore.settings.isDropProtectionOn = on
            client.dropProtectionChanged()
        }
        /// Answers the App's question whether the network is held, as the service would.
        func answerHeld(_ client: Client, silent: Bool = false) {
            while !client.holdReplies.isEmpty { client.holdReplies.removeFirst()(silent ? nil : client.proxy.held) }
        }
        func recovering() -> Client {
            DispatchQueue.main.timers = []
            ProfileStore.settings = Settings(onDemandEnabled: false, onDemandRules: [])
            ProfileStore.profile = Profile()
            ProfileStore.username = "fixture-user"
            PhysicalNetwork.available = false
            let client = Client()
            ProfileStore.settings.onDemandEnabled = false
            client.onDemand.configure(enabled: false, rules: [])
            client.exerciseCommonLogin = true
            client.state = .connected
            client.awaitingRestartRecovery = true
            client.proxy.code = Client.State.disconnected.rawValue
            client.scheduleRestartRecovery(wasActive: true)
            DispatchQueue.main.pass(2)
            check(client.state == .reconnecting && client.protectedLoginRetryPending && client.proxy.held && client.starts == 0,
                  "§173: after a service restart the login waits for the network, held")
            return client
        }
        for networkBack in [true, false] {
            let client = recovering()
            PhysicalNetwork.available = networkBack
            setProtection(client, false)
            check(client.dropPushes == [false] && !client.proxy.held, "§173: turning protection off opens the network at once")
            answerHeld(client)
            if !networkBack {
                check(client.state == .reconnecting && client.protectedLoginRetryPending && client.starts == 0,
                      "§173: without a network it keeps waiting")
                PhysicalNetwork.available = true
                client.protectedLoginPathChanged()
            }
            check(client.state == .reconnecting && client.loginIntentActive && client.starts == 1,
                  "§173: it goes on reconnecting (network back first: \(networkBack), starts=\(client.starts))")
            DispatchQueue.main.pass(60)
            check(client.starts == 1 && !client.proxy.held && client.proxy.opens == 1 && client.loginProtectionNotice == nil
                  && !client.proxy.calls.contains("disconnect"),
                  "§173: one login, never held again, and the service keeps the session (no second phone request)")
        }
        // The service is still restarting: it does not answer yet.
        let absent = recovering()
        PhysicalNetwork.available = true
        absent.rpcSilent = true
        setProtection(absent, false)
        answerHeld(absent, silent: true)
        check(absent.starts == 0 && absent.protectedLoginRetryPending && absent.proxy.held, "§173: no answer yet: still waiting")
        absent.rpcSilent = false
        DispatchQueue.main.pass(4)
        check(!absent.proxy.held && absent.dropPushes == [false, false], "§173: the service is told again and lets go")
        answerHeld(absent)
        // The missed answer made the App read the state again: "disconnected", so this
        // goes the way of a first login and looks at the gateway before it signs in.
        absent.loginPreparation.phase = .ready
        absent.loginPreparation.done?()
        check(absent.starts == 1 && !absent.proxy.held && !absent.proxy.calls.contains("disconnect"), "§173: then it reconnects")
        // The first login, started by the user, waiting for the service or for its hold.
        for asked in [true, false] {
            DispatchQueue.main.timers = []
            ProfileStore.settings = Settings(onDemandEnabled: false, onDemandRules: [])
            PhysicalNetwork.available = true
            let first = Client()
            ProfileStore.settings.onDemandEnabled = false
            first.onDemand.configure(enabled: false, rules: [])
            first.exerciseCommonLogin = true
            if asked { first.rpcSilent = true } else { first.proxy.blocked = true }
            _ = first.connectWithStoredCredentials(manual: true)
            check(first.protectedLoginRetryPending == asked && (first.pendingProtectedStart != nil) == !asked, "§173: the first login waits")
            first.rpcSilent = false
            setProtection(first, false)
            check(first.protectedLoginRetryPending && first.loginIntentActive, "§173: it still counts as connecting")
            first.proxy.blocked = false
            first.proxy.drain()
            answerHeld(first)      // after letting go
            answerHeld(first)      // before the direct login
            first.loginPreparation.phase = .ready
            first.loginPreparation.done?()
            check(first.starts == 1 && !first.proxy.held && first.state == .disconnected && !first.proxy.calls.contains("disconnect"),
                  "§173: the first login goes on without protection (starts=\(first.starts))")
        }
        // What must not go on.
        let refused = recovering()
        PhysicalNetwork.available = true
        refused.onDemand.credentialsRefused()
        setProtection(refused, false)
        answerHeld(refused)
        DispatchQueue.main.pass(60)
        check(refused.starts == 0 && !refused.proxy.held && !refused.protectedLoginRetryPending,
              "§173: a refused password is not tried again")
        let untrusted = recovering()
        PhysicalNetwork.available = true
        untrusted.gatewayTrustFailed = true
        setProtection(untrusted, false)
        answerHeld(untrusted)
        DispatchQueue.main.pass(60)
        check(untrusted.starts == 0 && !untrusted.protectedLoginRetryPending && !untrusted.proxy.held, "§173: nor after a rejected certificate")
        for stopFirst in [true, false] {
            let stopped = recovering()
            PhysicalNetwork.available = true
            if stopFirst { stopped.disconnect() }
            stopped.proxy.blocked = !stopFirst
            setProtection(stopped, false)
            if !stopFirst { stopped.disconnect() }  // before the service answered
            stopped.proxy.blocked = false
            stopped.proxy.drain()
            answerHeld(stopped)
            DispatchQueue.main.pass(60)
            check(stopped.starts == 0 && !stopped.loginIntentActive && !stopped.proxy.held && !stopped.protectedLoginRetryPending,
                  "§173: a disconnect wins, \(stopFirst ? "before" : "right after") turning protection off")
        }
        // Off and on again before the service answered, and while waiting for the network.
        for waitsForNetwork in [false, true] {
            let toggled = recovering()
            PhysicalNetwork.available = !waitsForNetwork
            toggled.proxy.blocked = !waitsForNetwork
            setProtection(toggled, false)
            if waitsForNetwork { answerHeld(toggled) }
            setProtection(toggled, true)
            toggled.proxy.blocked = false
            toggled.proxy.drain()
            answerHeld(toggled)
            check(waitsForNetwork ? toggled.proxy.held && toggled.starts == 0 : toggled.starts == 1 && toggled.networkHeld,
                  "§173: turned on again, the login is protected at once (waits for the network: \(waitsForNetwork))")
        }
        // The relay cannot be prepared yet (no DNS): a recovering session tries again.
        let noDNS = recovering()
        PhysicalNetwork.available = true
        setProtection(noDNS, false)
        answerHeld(noDNS)
        for round in 2...4 {
            noDNS.loginStepFailed("解析不到网关地址，请检查网络", kind: .relayUnavailable)
            check(noDNS.protectedLoginRetryPending, "§173: a failed step is tried again")
            DispatchQueue.main.pass(30)
            check(noDNS.starts == round && !noDNS.proxy.held, "§173: retry \(round - 1) starts one login")
        }
        noDNS.loginStepFailed("未能读取钥匙串中的登录密码", kind: .credentialUnavailable)
        check(!noDNS.protectedLoginRetryPending, "§173: a password that cannot be read is not retried")
        // Another account saved while waiting.
        let renamed = recovering()
        ProfileStore.username = "another-user"
        PhysicalNetwork.available = true
        renamed.protectedLoginPathChanged()
        check(renamed.starts == 1 && renamed.networkHeld, "§173: another account saved while waiting is used, not dropped")
        ProfileStore.username = "fixture-user"
        ProfileStore.settings.isDropProtectionOn = true
        PhysicalNetwork.available = true

        print("\(count) production I/O wiring assertions passed")
    }
}
'''
for key, value in [('CALLBACKS', callbacks), ('METHODS', body), ('DISAPPEAR', disappear), ('EDITOR_FILL_BODY', fill_methods), ('LOGIN_GATEWAY_READINESS', readiness), ('PROTECTED_NOTICE', block((root/'Sources/Shared/HelperXPC.swift').read_text(), 'enum ProtectedLoginNotice'))]:
    fixture = fixture.replace(key, value)
# The whole of §175, on this fixture's client.
continuity = (root / 'Sources/App/HelperClient+LoginContinuity.swift').read_text().replace('extension HelperClient', 'extension Client')
output.write_text(fixture + continuity.replace('import Foundation', '', 1))
