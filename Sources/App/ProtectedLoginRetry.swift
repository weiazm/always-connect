import Foundation

/// Thin Swift shell over Rust `core/src/protected_login.rs` (DESIGN §69.10, §100.2).
final class ProtectedLoginRetryMachine {
    private var handle: OpaquePointer?

    init() { handle = ac_protected_login_retry_new() }
    deinit { if let handle { ac_protected_login_retry_free(handle) } }

    var retries: Int { Int(ac_protected_login_retry_count(handle)) }
    var pending: Bool { ac_protected_login_retry_pending(handle) != 0 }

    func recordNoAnswer() -> TimeInterval? {
        let milliseconds = ac_protected_login_retry_no_answer(handle)
        return milliseconds > 0 ? Double(milliseconds) / 1000.0 : nil
    }

    func takePendingTimer() -> Bool {
        ac_protected_login_retry_fire(handle) != 0
    }

    func reset() { ac_protected_login_retry_reset(handle) }
}

@_silgen_name("ac_protected_login_retry_new")
private func ac_protected_login_retry_new() -> OpaquePointer?
@_silgen_name("ac_protected_login_retry_free")
private func ac_protected_login_retry_free(_ state: OpaquePointer?)
@_silgen_name("ac_protected_login_retry_no_answer")
private func ac_protected_login_retry_no_answer(_ state: OpaquePointer?) -> UInt32
@_silgen_name("ac_protected_login_retry_fire")
private func ac_protected_login_retry_fire(_ state: OpaquePointer?) -> UInt32
@_silgen_name("ac_protected_login_retry_reset")
private func ac_protected_login_retry_reset(_ state: OpaquePointer?)
@_silgen_name("ac_protected_login_retry_count")
private func ac_protected_login_retry_count(_ state: OpaquePointer?) -> UInt32
@_silgen_name("ac_protected_login_retry_pending")
private func ac_protected_login_retry_pending(_ state: OpaquePointer?) -> UInt32
