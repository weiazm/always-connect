"""Exercise unified background-service restart state re-read (DESIGN §162) using production Swift methods."""
from pathlib import Path
import sys

repo, output = map(Path, sys.argv[1:])
client_src = '\n'.join(path.read_text() for path in sorted((repo / 'Sources/App').glob('HelperClient*.swift')))


def declaration(source: str, prefix: str, *, optional: bool = False) -> str:
    idx = source.find(prefix)
    if idx < 0:
        if optional:
            return ''
        raise SystemExit(f'Missing declaration: {prefix}')
    opening = source.index('{', idx)
    level = 1
    end = opening + 1
    while level:
        level += (source[end] == '{') - (source[end] == '}')
        end += 1
    return source[idx:end]


def on_test_clock(source: str) -> str:
    """The recovery's own waits run on the harness clock instead of real time."""
    for seconds in ('2', '5'):
        wait = f'DispatchQueue.main.asyncAfter(deadline: .now() + {seconds})'
        if source.count(wait) != 1:
            raise SystemExit(f'Expected one {seconds} s wait in scheduleRestartRecovery')
        source = source.replace(wait, f'self.recoveryAfter({seconds})')
    return source


members = [
    declaration(client_src, 'func resetConnection()', optional=True),
    declaration(client_src, 'func cancelServiceSync()', optional=True),
    declaration(client_src, 'func syncStateAfterServiceRestart(', optional=True),
    declaration(client_src, 'private func attemptServiceSync(', optional=True),
    declaration(client_src, 'func applyAuthoritativeNetworkHeld(', optional=True),
    declaration(client_src, 'func updateNetworkHeld(for phase: State)'),
    declaration(client_src, 'func forcedRestoreDone('),
    declaration(client_src, 'func finishNetworkResetAfterRefresh('),
    declaration(client_src, 'func networkResetFinished('),
    declaration(client_src, 'private func performHelperInstall('),
    declaration(client_src, 'func waitUntilServiceAnswers(', optional=True),
    on_test_clock(declaration(client_src, 'func scheduleRestartRecovery(wasActive: Bool, attempt: Int = 0)')),
    declaration(client_src, 'private func recoverAfterInterruption()'),
    declaration(client_src, 'func giveUpOnService()'),
    declaration(client_src, 'func endRestartRecovery()'),
    declaration(client_src, 'func serviceAnswered()'),
]

has_service_sync = (repo / 'Sources/App/ServiceSync.swift').is_file()
has_reset_conn = 'func resetConnection()' in client_src
has_confirmed_cleared = 'confirmedCleared: Bool' in declaration(client_src, 'func networkResetFinished(')
has_ask_detailed = 'func askDetailed<' in client_src

body = '''import Foundation

enum AppRole { static var isSettings = false }
enum ProtectedLoginNotice { static let serviceGone = "gone" }

struct EgressProtection: Equatable {
    var enabled: Bool = false
}

struct AppSettings {
    var activeProxyRoutes: [String] = []
    var proxiesPaused: Bool = false
    var egressProtection: EgressProtection?
    var isDropProtectionOn = true
}

enum ProfileStore {
    static var settings = AppSettings()
    static func loadAppSettings() -> AppSettings { settings }
    static func saveAppSettings(_ s: AppSettings, updatingEgress: Bool = false) { settings = s }
}

enum HelperInstaller {
    static var installedHelperOutdated = false
    static var installedHelperMatchesBundle: Bool { !installedHelperOutdated }
    static let installPrompt = "install"
    static var installHandler: ((String, @escaping (Result<Void, Error>) -> Void) -> Void)?
    static func install(prompt: String, completion: @escaping (Result<Void, Error>) -> Void) {
        if let h = installHandler { h(prompt, completion) } else { completion(.success(())) }
    }
}

final class Sessions {
    enum Reason { case forcedRestore, manualStop, disconnect }
    func invalidate(_ r: Reason) {}
}

final class DropTracker {
    func noteUserStop() {}
}

final class RelayStub {
    func stop() {}
}

final class OnDemandStub {
    func cancelResume() {}
    func serviceRecovered(_ completion: @escaping () -> Void) { completion() }
}

final class OnDemandDisconnectStub {
    func recover() {}
    func recheck() {}
}

final class HelperUpdateCoordinatorStub {
    var isWaiting = false
    var isPending = false
    var callbacks: [(Result<Void, Error>) -> Void] = []
    func finish(generation: UInt64) -> [(Result<Void, Error>) -> Void] {
        let out = callbacks
        callbacks = []
        isWaiting = false
        isPending = false
        return out
    }
}

final class FakeXPCConnection {
    var interruptionHandler: (() -> Void)?
    var invalidationHandler: (() -> Void)?
    var onInvalidate: (() -> Void)?
    var invalidated = false
    let stale: Bool
    init(stale: Bool, onInvalidate: (() -> Void)? = nil) {
        self.stale = stale
        self.onInvalidate = onInvalidate
    }
    func invalidate() {
        guard !invalidated else { return }
        invalidated = true
        onInvalidate?()
    }
}

final class ProxyStub {
    var onGetStatus: (((Int, String) -> Void) -> Void)?
    var onGetNetworkHeld: (((Bool) -> Void) -> Void)?
    var onGetOwnProtectionHeld: (((Bool) -> Void) -> Void)?

    func getStatus(_ reply: @escaping (Int, String) -> Void) {
        onGetStatus?(reply)
    }
    func getNetworkHeld(withReply reply: @escaping (Bool) -> Void) {
        onGetNetworkHeld?(reply)
    }
    func getOwnProtectionHeld(withReply reply: @escaping (Bool) -> Void) {
        onGetOwnProtectionHeld?(reply)
    }
}

final class HelperClient {
    enum AskOutcome<Value> {
        case value(Value)
        case timedOut
        case transportError

        var value: Value? {
            if case .value(let v) = self { return v }
            return nil
        }
    }

    struct ServiceMark: Equatable {
        let losses: Int
        func replaced(_ old: ServiceMark) -> Bool { losses > old.losses }
    }

    enum State: Int {
        case disconnected = 0, connecting = 1, authenticating = 2, awaitingApproval = 3, connected = 4, reconnecting = 5
    }
    enum LoginGatewayReadiness: Equatable { case idle, networkUnknown }

    let sessions = Sessions()
    let dropTracker = DropTracker()
    let onDemand = OnDemandStub()
    let onDemandDisconnect = OnDemandDisconnectStub()
    let helperUpdateCoordinator = HelperUpdateCoordinatorStub()
''' + ('''    let serviceSync = ServiceSyncMachine()
    var serviceSyncWorkItem: DispatchWorkItem?
    var serviceSyncInFlight = false
''' if has_service_sync else '') + '''
    var state: State = .disconnected
    var detail: String = ""
    var isDisconnecting = false
    var networkHeld = false
    var pfConfirmed = true
    var loginGatewayReadiness: LoginGatewayReadiness = .idle
    var gatewayTrustFailed = false
    var rejectedLoginHeld = false
    var preparingEngine = false
    var loginIntentActive = false
    // The login side of §175 has its own fixture (login-continuity-test.sh).
    enum LoginTurn { case late, recovered }
    var loginSettled = false, sessionLostWithService = false, restartRecoveryAsking = false
    var dropProtectionUntold = false
    func stopLogin(_ notice: String?) {}
    func dropLoginIntent() { loginIntentActive = false }
    func continueLogin(after turn: LoginTurn) {}
    func pushDropProtection(completion: @escaping () -> Void) { completion() }
    var loginProtectionNotice: String?
    var helperUnresponsive = false
    var helperAvailable = true
    var helperConnectionRefused = false
    var awaitingRestartRecovery = false
    var restartRecoveryPending = false
    var restartRecoveryGeneration = 0
    var stopAsked: ServiceMark?
    var stopUnconfirmed: Bool { stopAsked != nil }
    final class Relay { func repeatUnreachable() {} }
    var proxyOnlyRunning = false
    var proxyOnlyError: String?
    var resettingNetwork = false
    var endingApp = false
    var helperUpdateWaiting = false
    var helperUpdatePending = false
    var retiringRelay: RelayStub?
    var holdReadVersion: UInt64 = 0
    var connection: FakeXPCConnection?

    // Spies and controllable transport behavior
    let proxy = ProxyStub()
    var resetConnectionCalls = 0
    var staleConnectionHits = 0
    var statusCalls = 0
    var heldCalls = 0
    var refreshStatusCalls = 0
    var pushDirectDomainsCalls = 0
    var probeUnavailableCalls = 0
    var scheduledDelays: [(TimeInterval, () -> Void)] = []
    var recoverySteps: [(TimeInterval, () -> Void)] = []
    func recoveryAfter(_ delay: TimeInterval, _ work: @escaping () -> Void) { recoverySteps.append((delay, work)) }
    var statusResponses: [AskOutcome<(Int, String)>] = []
    var heldResponses: [AskOutcome<Bool>] = []
    var serviceMark = ServiceMark(losses: 0)
    var nowDate = Date(timeIntervalSince1970: 1_000)

    func currentDate() -> Date { nowDate }

    func takeRelay() -> RelayStub? { nil }
    func cancelProtectedLoginRetry() {}
    func watchLogin(_ event: String) {}
    func resetGatewayPreparation() { loginGatewayReadiness = .idle }
    func prepareGatewayWhileDirect() {}
    func refreshPfConfirmed() {}
    func updateHoldReminder() {}
    func markHelperReachable() { helperAvailable = true; helperConnectionRefused = false }
    func markHelperUnreachable() { helperAvailable = false }
    func probeHelperUnavailable(connectionRefused: Bool) { probeUnavailableCalls += 1 }
    func pushDirectDomains() { pushDirectDomainsCalls += 1 }
    func disconnect() {}
    func connectWithStoredCredentials() -> Bool { true }
    func refreshHeld() { updateNetworkHeld(for: state) }

    func refreshStatus() {
        refreshStatusCalls += 1
        ask(within: 15, { proxy, done in proxy.getStatus { done(($0, $1)) } }) { [weak self] (st: (Int, String)?) in
            guard let self, let (code, detail) = st else { return }
            self.markHelperReachable()
            self.applyState(stateCode: code, detail: detail)
        }
    }

    func applyState(stateCode: Int, detail: String) {
        let parsed = State(rawValue: stateCode) ?? .disconnected
        self.detail = detail
        self.state = parsed
        updateNetworkHeld(for: parsed)
    }

    func fetchNetworkHeld(completion: @escaping (Bool?) -> Void) {
        ask({ $0.getNetworkHeld(withReply: $1) }, completion: completion)
    }

    func egressRPC<Value>(_ call: @escaping (ProxyStub, @escaping (Value) -> Void) -> Void,
                          completion: @escaping (Value?) -> Void) {
        ask(call, completion: completion)
    }

    func scheduleServiceSync(after delay: TimeInterval, _ work: @escaping () -> Void) {
        scheduledDelays.append((delay, work))
    }

    func ask<Value>(within limit: TimeInterval = 3,
                    _ call: @escaping (ProxyStub, @escaping (Value) -> Void) -> Void,
                    completion: @escaping (Value?) -> Void) {
        askDetailed(within: limit, call) { outcome in
            completion(outcome.value)
        }
    }

    func askDetailed<Value>(within limit: TimeInterval = 3,
                            _ call: @escaping (ProxyStub, @escaping (Value) -> Void) -> Void,
                            completion: @escaping (AskOutcome<Value>) -> Void) {
        // Simulate macOS NSXPCConnection behavior after `launchctl bootout` + `bootstrap`:
        // Sending on a pre-bootout connection fails asynchronously via invalidationHandler
        // (queued onto main queue AFTER the current turn's refreshStatus + refreshHeld),
        // setting connection = nil and bumping holdReadVersion (just like helperTransportLost).
        if let conn = connection, conn.stale {
            staleConnectionHits += 1
            DispatchQueue.main.async { [weak self, weak conn] in
                guard let self, let conn, self.connection === conn else { return }
                self.connection = nil
                self.holdReadVersion &+= 1
                self.helperAvailable = false
                self.helperConnectionRefused = true
            }
            completion(.transportError)
            return
        }
        if connection == nil {
            connection = FakeXPCConnection(stale: false)
        }
        var completed = false
        func finish(_ outcome: AskOutcome<Value>) {
            guard !completed else { return }
            completed = true
            completion(outcome)
        }
        proxy.onGetStatus = { [weak self] reply in
            guard let self else { return }
            self.statusCalls += 1
            if !self.statusResponses.isEmpty {
                switch self.statusResponses.removeFirst() {
                case .value(let next): reply(next.0, next.1)
                case .timedOut: finish(.timedOut)
                case .transportError: finish(.transportError)
                }
            } else {
                reply(0, "")
            }
        }
        proxy.onGetNetworkHeld = { [weak self] reply in
            guard let self else { return }
            self.heldCalls += 1
            if !self.heldResponses.isEmpty {
                switch self.heldResponses.removeFirst() {
                case .value(let next): reply(next)
                case .timedOut: finish(.timedOut)
                case .transportError: finish(.transportError)
                }
            } else {
                reply(false)
            }
        }
        proxy.onGetOwnProtectionHeld = proxy.onGetNetworkHeld
        call(proxy) { val in
            finish(.value(val))
        }
    }

    func testFinishReset(persistDisabled: Bool, confirmedCleared: Bool) {
''' + ('        networkResetFinished(persistDisabled: persistDisabled, confirmedCleared: confirmedCleared)\n'
       if has_confirmed_cleared else
       '        networkResetFinished(persistDisabled: persistDisabled)\n') + '''    }

    func testForcedRestoreDone(confirmedCleared: Bool) {
''' + ('        forcedRestoreDone(confirmedCleared: confirmedCleared)\n'
       if has_confirmed_cleared else
       '        forcedRestoreDone()\n') + '''    }

    func testPerformInstall() {
        performHelperInstall(generation: 1)
    }

    func testRecoverAfterInterruption(wasActive: Bool) {
        recoverAfterInterruption()
    }

    func runNextScheduledRetry() -> Bool {
        guard !scheduledDelays.isEmpty else { return false }
        let (_, work) = scheduledDelays.removeFirst()
        work()
        return true
    }

''' + '\n\n'.join('    ' + m.replace('\n', '\n    ') for m in members if m) + '\n}\n'

# Instrument resetConnection() if present so harness can verify it ran.
if has_reset_conn:
    body = body.replace(
        '    func resetConnection() {\n',
        '    func resetConnection() {\n        resetConnectionCalls += 1\n',
        1,
    )

# Replace real DispatchQueue.main.asyncAfter inside attemptServiceSync and waitUntilServiceAnswers so harness drives retries deterministically.
body = body.replace(
    'DispatchQueue.main.asyncAfter(deadline: .now() + delay, execute: item)',
    'self.scheduleServiceSync(after: delay) { item.perform() }',
)
body = body.replace(
    'if Date() >= deadline { completion(false); return }',
    'if self.currentDate() >= deadline { completion(false); return }',
)
body = body.replace(
    'DispatchQueue.main.asyncAfter(deadline: .now() + (answer == nil ? 0 : 1)) {',
    'self.scheduleServiceSync(after: (answer == nil ? 0 : 1)) {',
)
body = body.replace(
    'DispatchQueue.main.asyncAfter(deadline: .now() + nextDelay) {',
    'self.scheduleServiceSync(after: nextDelay) {',
)

output.write_text(body)
