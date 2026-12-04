import Foundation

@_silgen_name("ac_network_fallback_arm")
func ac_network_fallback_arm(_ boot: UnsafePointer<CChar>, _ uid: UInt32, _ deadline: Int64) -> Int32
@_silgen_name("ac_network_fallback_disarm")
func ac_network_fallback_disarm(_ boot: UnsafePointer<CChar>, _ uid: UInt32) -> Int32
@_silgen_name("ac_network_fallback_arm_receipt")
func ac_network_fallback_arm_receipt(_ boot: UnsafePointer<CChar>, _ uid: UInt32, _ deadline: Int64) -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_network_fallback_disarm_report")
func ac_network_fallback_disarm_report(_ boot: UnsafePointer<CChar>, _ uid: UInt32) -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_network_fallback_run")
func ac_network_fallback_run(_ boot: UnsafePointer<CChar>) -> Int32

enum NetworkFallback {
    static func request(_ reply: (Bool, String) -> Void, operation: (UnsafePointer<CChar>, UInt32) -> Int32) {
        guard let boot = BootSession.id, let caller = NSXPCConnection.current() else {
            reply(false, "没能确认发起请求的 App")
            return
        }
        switch boot.withCString({ operation($0, caller.effectiveUserIdentifier) }) {
        case 0: reply(true, "")
        case 1: reply(false, "断网兜底的截止时间须在未来 24 小时内")
        case 2: reply(false, "已有断网兜底在等待或正在恢复网络")
        default: reply(false, "断网兜底不可用，请检查后台服务")
        }
    }

    /// Arm, and on success reply with the host network capture receipt
    /// (§94.9) as JSON.
    static func arm(_ deadline: Int64, _ reply: (Bool, String) -> Void) {
        receipt(reply, key: "receipt") { boot, uid in ac_network_fallback_arm_receipt(boot, uid, deadline) }
    }

    /// Disarm, and on success reply with the host network report (§94.9)
    /// as JSON.
    static func disarm(_ reply: (Bool, String) -> Void) {
        receipt(reply, key: "report") { boot, uid in ac_network_fallback_disarm_report(boot, uid) }
    }

    private static func receipt(_ reply: (Bool, String) -> Void, key: String,
                                operation: (UnsafePointer<CChar>, UInt32) -> UnsafeMutablePointer<CChar>?) {
        guard let boot = BootSession.id, let caller = NSXPCConnection.current() else {
            reply(false, "没能确认发起请求的 App")
            return
        }
        let text = boot.withCString { NetworkGuard.take(operation($0, caller.effectiveUserIdentifier)) } ?? ""
        let object = (try? JSONSerialization.jsonObject(with: Data(text.utf8))) as? [String: Any]
        let code = object?["code"] as? Int ?? 3
        guard code == 0 else {
            request(reply) { _, _ in Int32(code) }
            return
        }
        if let value = object?[key], !(value is NSNull),
           let data = try? JSONSerialization.data(withJSONObject: value, options: [.sortedKeys]) {
            reply(true, String(decoding: data, as: UTF8.self))
        } else {
            reply(true, "")
        }
    }
}
