import Foundation

/// Executes one ordered configuration handoff. Rust owns retry timing and tokens.
final class ProxyOnlyStartup {
    struct Service {
        let isCurrent: () -> Bool
        let rules: (@escaping (Bool) -> Void) -> Void
        let egress: ((@escaping (Bool) -> Void) -> Void)?
        let activate: (@escaping (Bool, String) -> Void) -> Void
    }

    private let machine = OnDemandMachine("proxy_startup")
    var schedule: (TimeInterval, @escaping () -> Void) -> Void = { seconds, action in
        DispatchQueue.main.asyncAfter(deadline: .now() + seconds, execute: action)
    }

    func start(open: @escaping (@escaping (Service) -> Void) -> Void, rulesReply: ((Bool?) -> Void)?,
               result: @escaping (Bool, String) -> Void) {
        send(["kind": "begin"], open: open, rulesReply: rulesReply, result: result)
    }

    /// Applying, or waiting to try again.
    var running: Bool { ["Applying", "Waiting"].contains(machine.state["phase"] as? String) }
    func cancel() { machine.send(["kind": "cancel"]) }

    private func send(_ event: [String: Any], open: @escaping (@escaping (Service) -> Void) -> Void,
                      rulesReply: ((Bool?) -> Void)?, result: @escaping (Bool, String) -> Void) {
        machine.send(event) { action in
            if action["kind"] as? String == "exhausted" {
                result(false, "后台服务没有确认代理启动")
                return
            }
            guard let token = action["token"] as? UInt64 else { return }
            switch action["kind"] as? String {
            case "schedule":
                guard let delay = action["seconds"] as? Double else { return }
                schedule(delay) { [weak self] in
                    self?.send(["kind": "retry", "token": token], open: open, rulesReply: nil, result: result)
                }
            case "apply":
                apply(token, open: open, rulesReply: rulesReply, result: result)
            default: break
            }
        }
    }

    private func apply(_ token: UInt64, open: @escaping (@escaping (Service) -> Void) -> Void,
                       rulesReply: ((Bool?) -> Void)?, result: @escaping (Bool, String) -> Void) {
        var notifyRules = rulesReply
        let current = { [weak self] in
            self?.machine.send(["kind": "is_current", "token": token]) == true
        }
        let finish: (Bool, String) -> Void = { [weak self] running, reason in
            guard current() else { return }
            self?.machine.send(["kind": "finish", "token": token])
            result(running, reason)
        }
        schedule(3) { [weak self] in
            // A newer settings change can supersede this attempt. Its caller
            // still needs the normal timeout even though the old work is fenced.
            notifyRules?(nil)
            notifyRules = nil
            guard current() else { return }
            self?.send(["kind": "timeout", "token": token], open: open, rulesReply: nil, result: result)
        }
        open { service in
            let valid = { current() && service.isCurrent() }
            let activate = {
                guard valid() else { return }
                service.activate { running, reason in
                    if valid() { finish(running, reason) }
                }
            }
            service.rules { accepted in
                guard valid() else { return }
                notifyRules?(accepted)
                notifyRules = nil
                guard valid() else { return }
                guard accepted else { finish(false, "后台服务未应用分流规则"); return }
                if let egress = service.egress {
                    egress { accepted in
                        guard valid() else { return }
                        if accepted { activate() } else { finish(false, "后台服务未应用出口保护规则") }
                    }
                } else {
                    activate()
                }
            }
        }
    }
}
