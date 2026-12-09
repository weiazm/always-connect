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
    'enum State: Int', 'var ownLoginProgressText: String?', 'var panelConnectionState: State', 'var stateLine: String', 'var showsConnected: Bool',
    'var certificateProtectionText: String', 'func showGatewayRejection()',
    'func observeRelayTrust(', 'func confirmRelayRecovery()',
    'func updateCiscoTrust(', 'func updateNetworkHeld(',
]
status_source = (repo / 'Sources/App/ControlStatus.swift').read_text()
holding = re.search(r'"drop_protection": \["on": [^,]+, "holding": ([^\]]+)\]', status_source)[1]
output.write_text('''import Foundation
enum Observability {
    enum Event { case certificateRejected }
    static func record(_ event: Event) {}
}
struct ProfileStore {
    struct Profile { var server = "gateway.example" }
    static func loadProfile() -> Profile { Profile() }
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
final class HelperClient {
    enum GatewayReadiness { case idle, ready }
    let service = Service()
    var state = State.connected
    var detail = ""
    var hasCredentials = true
    var onDemandPaused = false
    var onDemandRuleName: String?
    var usesCisco = false
    var dropRetryCount = 0
    var networkHeld = false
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
    var pendingProtectedStart: UInt64?
    var protectedLoginRetryPending = false
    var awaitingCiscoStart = false
    var relayGeneration = 1
    var connectedSince: Date?
    var sessionProven = true
    func fetchNetworkHeld(completion: @escaping (Bool?) -> Void) { networkHoldReplies.append(completion) }
    func resetGatewayPreparation() {}
    func prepareGatewayWhileDirect() {}
    func startConnectionCheck() {}
    func egressRPC(_ call: (Service, @escaping (Bool) -> Void) -> Void, completion: @escaping (Bool?) -> Void) {
        call(service) { completion($0) }
    }
''' + '\n'.join(declaration(m) for m in members) + '\n}\n'
    + f'func reportedHolding(_ manager: HelperClient) -> Bool {{ {holding} }}\n')
