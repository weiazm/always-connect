import Foundation

enum DiagnosticCheckupPolicy {
    enum Reply {
        case items([LeakCheckItem])
        case legacy
        case invalid
        case timeout
    }

    /// The sender may never return. Complete on the main queue exactly once.
    static func request(
        send: (@escaping (String) -> Void) -> Void,
        scheduleTimeout: (@escaping () -> Void) -> Void = { timeout in
            DispatchQueue.main.asyncAfter(deadline: .now() + 8) { timeout() }
        },
        completion: @escaping (Reply) -> Void
    ) {
        var pending: ((Reply) -> Void)? = completion
        func finish(_ reply: Reply) {
            guard let completion = pending else { return }
            pending = nil
            completion(reply)
        }
        scheduleTimeout { finish(.timeout) }
        send { json in
            DispatchQueue.main.async {
                guard pending != nil else { return }
                let items = try? JSONDecoder().decode([LeakCheckItem].self, from: Data(json.utf8))
                guard let items, !items.isEmpty else { return finish(.invalid) }
                if items.allSatisfy({ $0.id != nil }) {
                    finish(.items(items))
                } else if items.allSatisfy({ $0.id == nil }) {
                    finish(.legacy)
                } else {
                    finish(.invalid)
                }
            }
        }
    }

    static func summary(_ rows: [LeakCheckItem]) -> String {
        let graded = rows.filter { !$0.informational && $0.warning != true }
        let counts = [
            (graded.filter(\.passed).count, "通过"),
            (graded.filter { !$0.passed }.count, "有问题"),
            (rows.filter { !$0.informational && $0.warning == true }.count, "留意"),
            (rows.filter(\.informational).count, "仅供参考")
        ]
        return counts.compactMap { count, label in count > 0 ? "\(count) 项\(label)" : nil }
            .joined(separator: " · ")
    }
}
