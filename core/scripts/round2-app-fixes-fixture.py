"""Exercise Round-2 App fixes (R2-8C/8D/8E, R2-10C, Low-5) using production Swift methods."""
from pathlib import Path
import sys

repo, output = map(Path, sys.argv[1:])
client_src = '\n'.join(path.read_text() for path in sorted((repo / 'Sources/App').glob('HelperClient*.swift')))
action_src = (repo / 'Sources/App/ActionConfiguration.swift').read_text()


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


client_members = [
    declaration(client_src, 'func pushDropProtection(completion: (() -> Void)? = nil)'),
    declaration(client_src, 'func resumeOwnSessionIfOrphaned(stateCode: Int)'),
    declaration(client_src, 'func updateHelperAtLaunch(thenConnect connect: Bool)'),
    declaration(client_src, 'func syncProxyOnly()'),
    declaration(client_src, 'private func sendEgressDetailed(', optional=True),
    declaration(client_src, 'func sendEgress(_ config: EgressProtection,'),
    declaration(client_src, 'private func applyEgress(_ desired: EgressProtection?,'),
]

action_members = [
    declaration(action_src, 'static func egressSaveFailureMessage(', optional=True),
    declaration(action_src, 'static func saveEgress(_ config: EgressProtection,'),
]

body = '''import Foundation

struct EgressProtection: Equatable, Codable {
    var enabled: Bool = false
    var tag: String = ""
    var backgroundServiceJSON: String? {
        guard let data = try? JSONEncoder().encode(self) else { return nil }
        return String(decoding: data, as: UTF8.self)
    }
    func permitsActivation(comparedTo previous: EgressProtection) -> Bool { true }
}

struct AppSettings {
    var isDropProtectionOn: Bool = true
    var egressProtection: EgressProtection?
    var clientCertificate: String? = "cert-sha256"
}

struct Profile {
    var server: String = "vpn-a.example"
}

enum ProfileStore {
    static var profile = Profile()
    static var settings = AppSettings()
    static func loadProfile() -> Profile { profile }
    static func saveProfile(_ p: Profile) { profile = p }
    static func loadAppSettings() -> AppSettings { settings }
    static func saveAppSettings(_ s: AppSettings, updatingEgress: Bool = false) { settings = s }
}

enum HelperInstaller {
    static var installedHelperOutdated = false
    static var installedHelperMatchesBundle: Bool { !installedHelperOutdated }
    static let updatePrompt = "update"
}

final class Sessions {
    enum Reason { case serverChanged, manualStop, disconnect }
    var invalidated: [Reason] = []
    var claimedOrphan = false
    func invalidate(_ r: Reason) { invalidated.append(r) }
    func claimOrphaned() -> Bool {
        guard !claimedOrphan else { return false }
        claimedOrphan = true
        return true
    }
}

final class OnDemand {
    var allows = true
    func permitsConnection() -> Bool { allows }
}

final class ProxyOnlyStartupStub {
    var cancelCount = 0
    var running = false
    func cancel() { cancelCount += 1; running = false }
}

final class ProxyStub {
    var dropReplies: [(Bool, (Bool) -> Void)] = []
    var statusReplies: [((Int, String)) -> Void] = []
    var egressCalls: [(String, (Bool) -> Void)] = []

    func setDropProtection(_ on: Bool, withReply reply: @escaping (Bool) -> Void) {
        dropReplies.append((on, reply))
    }
    func getStatus(_ reply: @escaping (Int, String) -> Void) {
        statusReplies.append(reply)
    }
    func setEgressProtection(_ json: String, withReply reply: @escaping (Bool) -> Void) {
        egressCalls.append((json, reply))
    }
}

final class HelperClient {
    static var shared = HelperClient()
    enum State: Int { case disconnected = 0, connecting = 1, authenticating = 2, awaitingApproval = 3, connected = 4, reconnecting = 5 }

    let proxy = ProxyStub()
    let sessions = Sessions()
    let onDemand = OnDemand()
    let proxyOnlyStartup = ProxyOnlyStartupStub()

    var state: State = .disconnected
    var detail: String = ""
    var networkHeld: Bool = false
    var endingApp: Bool = false
    var resettingNetwork: Bool = false
    var preparingEngine: Bool = false
    var loginIntentActive: Bool = false
    var pendingProtectedStart: UInt64?
    var protectedLoginRetryPending: Bool = false
    var loginProtectionNotice: String?
    var helperIgnoresDropSetting: Bool = false
    var dropProtectionUntold = false
    var protectsDrops: Bool { ProfileStore.loadAppSettings().isDropProtectionOn || helperIgnoresDropSetting }
    var relay: AnyObject?
    var retiringRelay: AnyObject?
    var egressSavePending: Bool = false
    var restartSessionGeneration: UInt64 = 0

    // Test hooks & spies
    var disconnectCalls: [(Bool, ((Bool) -> Void)?)] = []
    var engineStoppedCallbacks: [() -> Void] = []
    var networkHoldReplies: [(Bool?) -> Void] = []
    var connectCalls: [Bool] = []
    var refreshHeldCount = 0
    var pushDirectDomainsCount = 0
    var updateEgressMonitoringCount = 0
    var finishLaunchConnectArgs: [Bool] = []
    var helperUpdateWaiting = false
    var helperUpdatePending = false
    struct HelperUpdateCoordinatorStub {
        enum Decision { case joinedInFlight, startNow(UInt64), deferWait(UInt64) }
        var isWaiting = false
        var isPending = false
        func request(snapshot: Int, completion: @escaping (Result<Void, Error>) -> Void) -> Decision { .startNow(1) }
    }
    let helperUpdateCoordinator = HelperUpdateCoordinatorStub()
    var helperUpdateSnapshot: Int { 0 }
    func finishLaunchConnection(_ connect: Bool) { finishLaunchConnectArgs.append(connect) }
    func waitUntilServiceAnswers(deadline: Date, completion: @escaping (Bool) -> Void) { completion(true) }
    func performHelperInstall(generation: UInt64, prompt: String) {}
    func whenSettled(generation: UInt64, tries: Int) {}
    var nextAskTimesOut = false
    var nextEgressRPCTimesOut = false
    var saveEgressOverride: ((EgressProtection, EgressProtection?, @escaping (Bool) -> Void) -> Void)?

    func cancelProtectedLoginRetry() { protectedLoginRetryPending = false }
    func resetGatewayPreparation() {}
    func prepareGatewayWhileDirect() {}
    func refreshHeld() { refreshHeldCount += 1 }
    func pushDirectDomains() { pushDirectDomainsCount += 1 }
    func updateEgressMonitoring() { updateEgressMonitoringCount += 1 }
    func applyState(stateCode: Int, detail: String) {
        self.state = State(rawValue: stateCode) ?? .disconnected
        self.detail = detail
    }
    func fetchNetworkHeld(completion: @escaping (Bool?) -> Void) {
        networkHoldReplies.append(completion)
    }
    func whenOwnEngineStopped(timeout: TimeInterval, completion: @escaping () -> Void) {
        engineStoppedCallbacks.append(completion)
    }
    func connectWithStoredCredentials(manual: Bool = false) -> Bool {
        connectCalls.append(manual)
        return true
    }
    func disconnect(cancelsRestart: Bool = true, completion: ((Bool) -> Void)? = nil) {
        if cancelsRestart { restartSessionGeneration &+= 1 }
        loginProtectionNotice = nil
        disconnectCalls.append((cancelsRestart, completion))
    }
    enum AskOutcome<Value> {
        case value(Value), timedOut, transportError
        var value: Value? { if case .value(let v) = self { return v } else { return nil } }
    }
    func readStateAgain() {}
    func askDetailed<T>(late: (() -> Void)? = nil, _ call: (ProxyStub, @escaping (T) -> Void) -> Void, completion: @escaping (AskOutcome<T>) -> Void) {
        ask(call) { (answer: T?) in completion(answer.map { .value($0) } ?? .timedOut) }
    }
    func ask<T>(_ call: (ProxyStub, @escaping (T) -> Void) -> Void, completion: @escaping (T?) -> Void) {
        if nextAskTimesOut {
            nextAskTimesOut = false
            completion(nil)
            return
        }
        call(proxy) { completion($0) }
    }
    func egressRPC<T>(_ call: (ProxyStub, @escaping (T) -> Void) -> Void, completion: @escaping (T?) -> Void) {
        guard !HelperInstaller.installedHelperOutdated else {
            completion(nil)
            return
        }
        if nextEgressRPCTimesOut {
            nextEgressRPCTimesOut = false
            completion(nil)
            return
        }
        call(proxy) { completion($0) }
    }
    func saveEgress(_ config: EgressProtection, replacing previous: EgressProtection? = nil,
                    completion: @escaping (Bool) -> Void) {
        if let override = saveEgressOverride {
            override(config, previous, completion)
            return
        }
        applyEgress(config, replacing: previous, completion: completion)
    }
    func testApplyEgress(_ desired: EgressProtection?, replacing previous: EgressProtection? = nil,
                         completion: @escaping (Bool) -> Void) {
        applyEgress(desired, replacing: previous, completion: completion)
    }
''' + '\n'.join(m for m in client_members if m) + '''
}

enum ActionDispatcher {
    struct Reply: Equatable {
        let ok: Bool
        let code: String
        let message: String
        static func success() -> Reply { Reply(ok: true, code: "ok", message: "") }
        static func failure(_ code: String, _ message: String) -> Reply { Reply(ok: false, code: code, message: message) }
    }
    static func notifyPreferencesChanged() {}
''' + '\n'.join(m for m in action_members if m) + '''
}
'''

output.write_text(body)
