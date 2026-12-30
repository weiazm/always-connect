import Foundation

/// Thin Swift shell over Rust `core/src/service_sync.rs` (DESIGN §162).
/// Coordinates bounded retries when re-reading `(state, networkHeld)` after a
/// background service restart or transient XPC miss, even when the panel is closed.
final class ServiceSyncMachine {
    enum Decision: Equatable {
        case ignore
        case synced
        case exhausted
        case retryAfter(TimeInterval)
    }

    private var handle: OpaquePointer?

    init() { handle = ac_service_sync_new() }
    deinit { if let handle { ac_service_sync_free(handle) } }

    var active: Bool { ac_service_sync_active(handle) != 0 }

    func begin() -> UInt32 {
        ac_service_sync_begin(handle)
    }

    func recordResult(generation: UInt32, statusOk: Bool, heldOk: Bool) -> Decision {
        let code = ac_service_sync_result(handle, generation, statusOk ? 1 : 0, heldOk ? 1 : 0)
        switch code {
        case 0: return .ignore
        case 1: return .synced
        case 2: return .exhausted
        default: return .retryAfter(TimeInterval(code) / 1000)
        }
    }

    func cancel() { ac_service_sync_cancel(handle) }
    func noteSynced() { ac_service_sync_note_synced(handle) }
}

@_silgen_name("ac_service_sync_new")
private func ac_service_sync_new() -> OpaquePointer?
@_silgen_name("ac_service_sync_free")
private func ac_service_sync_free(_ state: OpaquePointer?)
@_silgen_name("ac_service_sync_begin")
private func ac_service_sync_begin(_ state: OpaquePointer?) -> UInt32
@_silgen_name("ac_service_sync_result")
private func ac_service_sync_result(_ state: OpaquePointer?, _ generation: UInt32, _ statusOk: UInt32, _ heldOk: UInt32) -> UInt32
@_silgen_name("ac_service_sync_cancel")
private func ac_service_sync_cancel(_ state: OpaquePointer?)
@_silgen_name("ac_service_sync_note_synced")
private func ac_service_sync_note_synced(_ state: OpaquePointer?)
@_silgen_name("ac_service_sync_active")
private func ac_service_sync_active(_ state: OpaquePointer?) -> UInt32
