import Foundation

enum ProtectedLoginStart {
    case manual, automatic
}

enum ProtectedLoginWaitReason: UInt32 {
    case service = 0
    case physicalNetwork = 1
    case previousStop = 2
}

/// Thin Swift shell over Rust `core/src/protected_login.rs` (DESIGN §106).
final class ProtectedLoginRetryMachine {
    enum TimerAction {
        case ignore, retry, wait(TimeInterval)
    }

    private var handle: OpaquePointer?

    init() { handle = ac_protected_login_retry_new() }
    deinit { if let handle { ac_protected_login_retry_free(handle) } }

    var pending: Bool { ac_protected_login_retry_pending(handle) != 0 }
    var waitingForNetwork: Bool { ac_protected_login_retry_waiting_for_network(handle) != 0 }
    var waitingForPreviousStop: Bool { ac_protected_login_retry_waiting_for_previous_stop(handle) != 0 }

    func wait(forNetwork: Bool, start: ProtectedLoginStart) -> TimeInterval? {
        wait(for: forNetwork ? .physicalNetwork : .service, start: start)
    }

    func wait(for reason: ProtectedLoginWaitReason, start: ProtectedLoginStart) -> TimeInterval? {
        let delay = ac_protected_login_retry_wait(handle, reason.rawValue, start == .manual ? 0 : 1)
        return delay == 0 ? nil : TimeInterval(delay) / 1000
    }

    func timerFired(physicalReady: Bool) -> TimerAction {
        let result = ac_protected_login_retry_fire(handle, physicalReady ? 1 : 0)
        switch result {
        case 0: return .ignore
        case 1: return .retry
        default: return .wait(TimeInterval(result) / 1000)
        }
    }

    /// The engine is under way: the next failure starts from the short pause again.
    func noteProgress() { if !pending { reset() } }

    func reset() { ac_protected_login_retry_reset(handle) }

    /// Effective wait delay after arming the path watcher: if the physical path
    /// already recovered before the wait was armed, schedule a prompt recheck
    /// on the first wait instead of idling for the full backoff (DESIGN §157.5).
    static func effectiveDelay(after delay: TimeInterval, waitingForNetwork: Bool,
                               physicalReady: Bool, recheckNow: Bool,
                               requireDropProtection: Bool) -> TimeInterval {
        guard waitingForNetwork, recheckNow, physicalReady else { return delay }
        return requireDropProtection ? min(delay, 0.5) : min(delay, 0.05)
    }

    static func pendingReason(for result: (Bool, [String], String)?) -> ProtectedLoginWaitReason? {
        guard let notice = result?.2 else { return .service }
        switch notice {
        case ProtectedLoginNotice.requestExpired: return .service
        case ProtectedLoginNotice.physicalNetworkUnavailable: return .physicalNetwork
        case ProtectedLoginNotice.previousSessionStopping: return .previousStop
        default: return nil
        }
    }

    static func waitingNotice(for reason: ProtectedLoginWaitReason) -> String {
        switch reason {
        case .physicalNetwork: return ProtectedLoginNotice.waitingForPhysicalNetwork
        case .previousStop: return ProtectedLoginNotice.previousSessionStopping
        case .service: return ProtectedLoginNotice.serviceSlowRetrying
        }
    }

    static func exhaustedNotice(for reason: ProtectedLoginWaitReason) -> String {
        reason == .previousStop ? ProtectedLoginNotice.previousSessionDidNotStop
            : ProtectedLoginNotice.serviceDidNotAnswer
    }
}

@_silgen_name("ac_protected_login_retry_new")
private func ac_protected_login_retry_new() -> OpaquePointer?
@_silgen_name("ac_protected_login_retry_free")
private func ac_protected_login_retry_free(_ state: OpaquePointer?)
@_silgen_name("ac_protected_login_retry_wait")
private func ac_protected_login_retry_wait(_ state: OpaquePointer?, _ reason: UInt32, _ automatic: UInt32) -> UInt32
@_silgen_name("ac_protected_login_retry_fire")
private func ac_protected_login_retry_fire(_ state: OpaquePointer?, _ physicalReady: UInt32) -> UInt32
@_silgen_name("ac_protected_login_retry_reset")
private func ac_protected_login_retry_reset(_ state: OpaquePointer?)
@_silgen_name("ac_protected_login_retry_waiting_for_network")
private func ac_protected_login_retry_waiting_for_network(_ state: OpaquePointer?) -> UInt32
@_silgen_name("ac_protected_login_retry_waiting_for_previous_stop")
private func ac_protected_login_retry_waiting_for_previous_stop(_ state: OpaquePointer?) -> UInt32
@_silgen_name("ac_protected_login_retry_pending")
private func ac_protected_login_retry_pending(_ state: OpaquePointer?) -> UInt32
