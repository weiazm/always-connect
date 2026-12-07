import Foundation

extension HelperClient {
    func startObservationAttempt(withHelper: Bool, gateway: String?) {
        let attempt = UInt32.random(in: 1...UInt32.max)
        Observability.setAttempt(attempt)
        Observability.record(.loginStart)
        if withHelper { noteObservation(.loginStart, attempt: attempt, gateway: gateway ?? "") }
    }

    func noteObservation(_ event: Observability.Event, detail: Observability.Detail = .none,
                         attempt: UInt32, gateway: String = "") {
        guard HelperInstaller.installedHelperMatchesBundle else { return }
        ensureConnection { proxy in
            guard Observability.attempt == attempt else { return }
            proxy.noteObservability(event.rawValue, detail: detail.rawValue, attempt: attempt, gateway: gateway) {}
        }
    }

    func fetchObservability(_ action: String, args: String = "{}", completion: @escaping (String?) -> Void) {
        if AppRole.isSettings {
            let command: String
            switch action {
            case "router": command = "observabilityRouter"
            case "diag.snapshot": command = "observabilitySnapshot"
            default: command = "observabilitySummary"
            }
            SettingsLink.shared.send(command, done: completion)
            return
        }
        guard HelperInstaller.installedHelperMatchesBundle else { completion(nil); return }
        var complete = false
        let finish: (String?) -> Void = { [weak self] value in
            guard !complete else { return }
            complete = true
            self?.endReadOnlyConnection()
            completion(value)
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 3) { finish(nil) }
        ensureConnection { proxy in
            guard !complete else { return }
            proxy.readObservability(action, args: args) { text in DispatchQueue.main.async { finish(text) } }
        }
    }
}
