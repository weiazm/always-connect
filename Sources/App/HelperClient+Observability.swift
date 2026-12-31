import Foundation

extension HelperClient {
    func startObservationAttempt(gateway: String?) {
        let attempt = UInt32.random(in: 1...UInt32.max)
        Observability.setAttempt(attempt)
        Observability.record(.loginStart)
        noteObservation(.loginStart, attempt: attempt, gateway: gateway ?? "")
    }

    func noteObservation(_ event: Observability.Event, detail: Observability.Detail = .none,
                         attempt: UInt32, gateway: String = "") {
        guard HelperInstaller.installedHelperMatchesBundle else { return }
        ask({ proxy, done in
            guard Observability.attempt == attempt else { return }
            proxy.noteObservability(event.rawValue, detail: detail.rawValue, attempt: attempt, gateway: gateway) { done(true) }
        }) { (_: Bool?) in }
    }

    func fetchObservability(_ action: String, args: String = "{}", completion: @escaping (String?) -> Void) {
        if AppRole.isSettings {
            let command: String
            switch action {
            case "router": command = "observabilityRouter"
            case "diag.snapshot": command = "observabilitySnapshot"
            case "pre-protection-flows": command = "observabilityPreFlows"
            case "pre-protection-checkup": command = "observabilityPreCheckup"
            default: command = "observabilitySummary"
            }
            SettingsLink.shared.send(command, done: completion)
            return
        }
        guard HelperInstaller.installedHelperMatchesBundle else { completion(nil); return }
        ask({ $0.readObservability(action, args: args, withReply: $1) }) { [weak self] text in
            self?.endReadOnlyConnection()
            completion(text)
        }
    }
}
