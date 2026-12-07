import Foundation

@main
struct CheckupReplyTest {
    @MainActor
    static func main() async {
        let current = #"[{"id":"proxy.tun","item":"网卡","passed":true,"informational":false,"detail":"正常"}]"#
        let legacy = #"[{"item":"网卡","passed":true,"informational":false,"detail":"正常"}]"#
        var lateReply: ((String) -> Void)?
        var deadline: (() -> Void)?
        var replies: [DiagnosticCheckupPolicy.Reply] = []
        DiagnosticCheckupPolicy.request(send: { lateReply = $0 }, scheduleTimeout: { deadline = $0 }) {
            replies.append($0)
        }
        precondition(replies.isEmpty)
        deadline?()
        guard case .timeout? = replies.first else { fatalError("FAIL missing timeout") }
        lateReply?(current)
        await drainMainQueue()
        precondition(replies.count == 1, "FAIL late reply completed a second time")

        for payload in [current, legacy, "{}", "[]", "invalid"] {
            var reply: DiagnosticCheckupPolicy.Reply?
            DiagnosticCheckupPolicy.request(send: { $0(payload) }, scheduleTimeout: { deadline = $0 }) {
                reply = $0
            }
            await drainMainQueue()
            deadline?()
            switch (payload, reply) {
            case (current, .items(let items)):
                precondition(items.first?.id == "proxy.tun")
            case (legacy, .legacy):
                break
            case ("{}", .invalid), ("[]", .invalid), ("invalid", .invalid):
                break
            default:
                fatalError("FAIL unexpected reply category")
            }
        }

        let passed = LeakCheckItem(item: "通过", passed: true, detail: "")
        let failed = LeakCheckItem(item: "问题", passed: false, detail: "")
        let warning = LeakCheckItem(warning: true, item: "留意", passed: true, detail: "")
        let info = LeakCheckItem(warning: true, item: "参考", passed: true, informational: true, detail: "")
        precondition(DiagnosticCheckupPolicy.summary([passed, failed, warning, info]) ==
                     "1 项通过 · 1 项有问题 · 1 项留意 · 1 项仅供参考")
        precondition(DiagnosticCheckupPolicy.summary([passed]) == "1 项通过")
        print("PASS checkup timeout, one completion, reply classification and summary")
    }

    static func drainMainQueue() async {
        await withCheckedContinuation { continuation in
            DispatchQueue.main.async { continuation.resume() }
        }
    }
}
