import Foundation

extension HelperClient {
    func sampleDNSCandidate(_ request: String, completion: @escaping (String?) -> Void) {
        if AppRole.isSettings {
            SettingsLink.shared.send("dnsCandidate", request, done: completion)
            return
        }
        guard (ownConnection && showsConnected) || proxyOnlyRunning else { completion(nil); return }
        egressRPC({ proxy, reply in proxy.sampleDNSCandidate(request, withReply: reply) }, completion: completion)
    }
}
