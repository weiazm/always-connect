"""Exercise the production App's status bindings without its installed service or keychain."""
import re
from pathlib import Path
import sys

repo, output = map(Path, sys.argv[1:])
source = '\n'.join(path.read_text() for path in sorted((repo / 'Sources/App').glob('HelperClient*.swift')))

def declaration(prefix):
    start = source.index(prefix)
    opening = source.index('{', start)
    level = 1
    end = opening + 1
    while level:
        level += (source[end] == '{') - (source[end] == '}')
        end += 1
    return source[start:end]

members = [
    'enum State: Int', 'var awaitsCode: Bool', 'var ownLoginProgressText: String?', 'var panelConnectionState: State', 'var stateLine: String', 'static var authRefusedText: String', 'var showsConnected: Bool',
    'var localNetworkRecoveryUnconfirmed: Bool',
    'var certificateProtectionText: String', 'func showGatewayRejection()',
    'func observeRelayTrust(', 'func confirmRelayRecovery(',
    'func updateNetworkHeld(', 'func applyAuthoritativeNetworkHeld(', 'var cutOff: Bool',
]
status_source = (repo / 'Sources/App/ControlStatus.swift').read_text()
m = re.search(r'"drop_protection": \["on": [^,]+, "holding": ([^\]]+)\]', status_source)
holding = m[1] if m else re.search(r'let holding = ([^\n]+)', status_source)[1]
output.write_text('''import Foundation
enum Observability {
    enum Event { case certificateRejected }
    static func record(_ event: Event) {}
}
struct ProfileStore {
    struct Profile { var server = "gateway.example" }
    static func loadProfile() -> Profile { Profile() }
}
enum HelperInstaller {
    static var installedHelperMatchesBundle = true
}
final class Notifier {
    static let shared = Notifier()
    var failures = 0
    func notifyGatewayCertificateFailure() { failures += 1 }
}
final class Service {
    var rejections: [(UInt64, (Bool) -> Void)] = []
    var recoveries: [(UInt64, (Bool) -> Void)] = []
    var holds: [(Bool) -> Void] = []
    func getOwnProtectionHeld(withReply: @escaping (Bool) -> Void) { holds.append(withReply) }
    func recordGatewayRejection(_ pin: String, incident: UInt64, withReply: @escaping (Bool) -> Void) {
        rejections.append((incident, withReply))
    }
    func hasVerifiedRelayTunnel(_ pin: String, incident: UInt64, withReply: @escaping (Bool) -> Void) {
        recoveries.append((incident, withReply))
    }
}
enum Reachability { enum Verdict { case unknown, ok, down } }
enum AppRole { static let isSettings = false }
final class HelperClient {
    enum GatewayReadiness: Equatable { case idle, ready, networkUnknown }
    let service = Service()
    var state = State.connected
    var detail = ""
    var loginChallengePending = false
    var awaitingCertificatePermission = false
    var hasCredentials = true
    var onDemandPaused = false
    var onDemandRuleName: String?
    var authRefused = false
    var dropRetryCount = 0
    var networkHeld = false
    var pfConfirmed = true
    private var holdReadVersion: UInt64 = 0
    var loginGatewayReadiness = GatewayReadiness.idle
    var networkHoldReplies: [(Bool?) -> Void] = []
    var proxyOnlyRunning = false
    var protectsDrops = true
    var loginProtectionNotice: String?
    var gatewayTrustFailed = false
    var rejectedLoginHeld = false
    var relayIncident: UInt64 = 0
    var revalidatedRelayPin: String?
    var pendingRecovery: UInt64?
    var preparingEngine = false
    var isDisconnecting = false
    var pendingProtectedStart: UInt64?
    var protectedLoginRetryPending = false
    var relayGeneration = 1
    var connectedSince: Date?
    var sessionProven = true
    var lastError: String?
    /// The production allowlist lives in Rust (login_failure_detail).
    static func ownLoginError(_ detail: String) -> String? { detail.hasPrefix("这台 Mac 找不到路由器") ? detail : nil }
    func fetchNetworkHeld(completion: @escaping (Bool?) -> Void) { networkHoldReplies.append(completion) }
    func resetGatewayPreparation() {}
    func prepareGatewayWhileDirect() {}
    struct Watch { func gone() {} }
    let reachability = Watch()
    var networkVerdict = Reachability.Verdict.unknown
    func updateReachability(unproven: Bool = false) {}
    var pfConfirmedRefreshCount = 0
    func refreshPfConfirmed() { pfConfirmedRefreshCount += 1 }
    var serviceSyncInFlight = false
    struct ServiceSyncStub { var active = false; func noteSynced() {} }
    let serviceSync = ServiceSyncStub()
    var endingApp = false
    var resettingNetwork = false
    func updateHoldReminder() {}
    /// No answer from the service, and how often it was asked meanwhile.
    var silent = false, asked = 0
    struct ServiceMark { func replaced(_ old: ServiceMark) -> Bool { false } }
    let serviceMark = ServiceMark()
    var stopAsked: ServiceMark?
    func disconnect() {}
    var later: [() -> Void] = []
    func syncStateAfterServiceRestart(resetConnection: Bool, pushRules: Bool, delayed: Bool = false) {}
    func egressRPC(_ call: (Service, @escaping (Bool) -> Void) -> Void, completion: @escaping (Bool?) -> Void) {
        guard HelperInstaller.installedHelperMatchesBundle, !silent else { asked += 1; completion(nil); return }
        call(service) { completion($0) }
    }
''' + '\n'.join(declaration(m) for m in members).replace('DispatchQueue.main.asyncAfter(deadline: .now() + 5) {', 'self.later.append {') + '\n}\n'
    + f'func reportedHolding(_ manager: HelperClient) -> Bool {{ {holding} }}\n')
