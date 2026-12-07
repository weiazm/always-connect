import Foundation

extension HelperSession {
    func readObservability(_ action: String, args: String, withReply reply: @escaping (String) -> Void) {
        DispatchQueue.global(qos: .utility).async {
            reply(Observability.read(action, args, helper: true) ?? "{}")
        }
    }

    func noteObservability(_ event: UInt32, detail: UInt32, attempt: UInt32, gateway: String,
                           withReply reply: @escaping () -> Void) {
        if event == Observability.Event.loginStart.rawValue, attempt != 0 {
            Observability.setAttempt(attempt)
            ac_network_snapshot_gateway(gateway)
            Observability.record(.loginStart)
        } else if event == Observability.Event.gatewayUnreachable.rawValue {
            ac_network_snapshot_relay_unreachable(attempt, detail)
        }
        reply()
    }
}

@_silgen_name("ac_network_snapshot_relay_unreachable")
private func ac_network_snapshot_relay_unreachable(_ attempt: UInt32, _ detail: UInt32)
@_silgen_name("ac_network_snapshot_gateway")
private func ac_network_snapshot_gateway(_ gateway: UnsafePointer<CChar>)
