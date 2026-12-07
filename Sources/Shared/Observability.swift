import Foundation

enum Observability {
    enum Event: UInt32 {
        case loginStart = 1, relayReady, gatewayConnected, approvalWaiting, approvalAccepted
        case tunnelReady, gatewayUnreachable, handshakeTimeout, authenticationRejected, approvalTimeout
        case certificateRejected, dropped, recovered, disconnected
        case serviceStarted = 25, serviceReplaced, forcedProcess, xpcDisconnected
        case restoreComplete, restoreCancelled, restoreFailed
        case dropProtectionEnabled, dropProtectionDisabled, egressEnabled, egressDisabled
        case proxyEnabled, proxyDisabled
        case restoreStarted, loginPreparationFailed
    }

    enum Detail: UInt32 {
        case none, panel, cli, onDemand, quit, upgrade, hostUnreachable, networkUnreachable, openconnect, hysteria, other
        case credentialUnavailable, relayUnavailable, serviceUnavailable
    }

    static func start(at directory: URL) {
        do {
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: 0o700])
            ac_event_history_init(directory.path)
        } catch {}
    }

    static func record(_ event: Event, _ detail: Detail = .none) {
        ac_event_history_record(event.rawValue, detail.rawValue)
    }

    static func setAttempt(_ id: UInt32) { ac_event_history_attempt(id) }
    static func flush() { ac_event_history_flush() }
    static var attempt: UInt32 { ac_event_history_current_attempt() }
    static func relayFailure(attempt: UInt32, detail: Detail) -> Bool {
        ac_event_history_relay_failure(attempt, detail.rawValue) == 1
    }

    static func read(_ action: String, _ args: String, helper: Bool) -> String? {
        take(ac_observability_read(action, args, helper ? 1 : 0))
    }

    static func events() -> [[String: Any]] {
        guard let text = take(ac_event_history_list()) else { return [] }
        return (try? JSONSerialization.jsonObject(with: Data(text.utf8))) as? [[String: Any]] ?? []
    }

    private static func take(_ pointer: UnsafeMutablePointer<CChar>?) -> String? {
        guard let pointer else { return nil }
        defer { observation_free(pointer) }
        return String(cString: pointer)
    }
}

@_silgen_name("ac_event_history_init") private func ac_event_history_init(_ path: UnsafePointer<CChar>)
@_silgen_name("ac_event_history_attempt") private func ac_event_history_attempt(_ id: UInt32)
@_silgen_name("ac_event_history_current_attempt") private func ac_event_history_current_attempt() -> UInt32
@_silgen_name("ac_event_history_relay_failure") private func ac_event_history_relay_failure(_ id: UInt32, _ detail: UInt32) -> UInt32
@_silgen_name("ac_event_history_record") private func ac_event_history_record(_ code: UInt32, _ detail: UInt32)
@_silgen_name("ac_event_history_list") private func ac_event_history_list() -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_event_history_flush") private func ac_event_history_flush()
@_silgen_name("ac_observability_read") private func ac_observability_read(
    _ action: UnsafePointer<CChar>, _ args: UnsafePointer<CChar>, _ helper: UInt32
) -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_string_free") private func observation_free(_ pointer: UnsafeMutablePointer<CChar>)
