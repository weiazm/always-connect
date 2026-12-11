import Foundation

@_silgen_name("ac_dns_candidate_job")
func ac_dns_candidate_job(_ engine: OpaquePointer?, _ standalone: OpaquePointer?, _ request: UnsafePointer<CChar>) -> OpaquePointer?
@_silgen_name("ac_dns_candidate_run")
private func ac_dns_candidate_run(_ job: OpaquePointer) -> UnsafeMutablePointer<CChar>?

extension HelperSession {
    func sampleDNSCandidate(_ request: String, withReply reply: @escaping (String) -> Void) {
        guard request.utf8.count <= 2048 else { reply("{}"); return }
        queue.async {
            let job = self.engine.map { $0.dnsCandidateJob(request) } ?? self.proxyOnly?.dnsCandidateJob(request)
            guard let job else { reply("{}"); return }
            DispatchQueue.global(qos: .utility).async {
                reply(NetworkGuard.take(ac_dns_candidate_run(job)) ?? "{}")
            }
        }
    }
}
