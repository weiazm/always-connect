import Foundation

/// Single-flight deferral & automatic-resume coordinator for background service
/// updates (`installHelper` / `updateHelperAtLaunch`, DESIGN.md §146.7).
///
/// Rules:
///   1. Defer starting an install while login is in flight: connecting,
///      authenticating, awaiting phone approval, login preparing
///      (`preparingEngine` / `pendingProtectedStart` / `protectedLoginRetryPending`),
///      awaiting a verification code (including during `.reconnecting`), or
///      awaiting macOS keychain certificate permission.
///   2. Allow at most ONE update in flight (waiting or installing) at any time:
///      concurrent callers join the active update and receive its final result.
///   3. Deferred updates resume automatically the instant state settles (or at
///      the 2-minute backstop cap, idempotently) and are never silently dropped.
final class HelperUpdateCoordinator {
    struct Snapshot: Equatable {
        /// Raw `HelperClient.State` code (0=disconnected, 1=connecting,
        /// 2=authenticating, 3=awaitingApproval, 4=connected, 5=reconnecting).
        var stateCode: Int
        var preparingEngine: Bool
        var hasPendingProtectedStart: Bool
        var protectedLoginRetryPending: Bool
        var loginChallengePending: Bool
        var awaitingCertificatePermission: Bool

        var shouldDefer: Bool {
            // Active interactive/pre-tunnel login phases.
            if stateCode == 1 || stateCode == 2 || stateCode == 3 {
                return true
            }
            // Login preparing phase (pre-engine gateway prep or protected login ticket/retry).
            if preparingEngine || hasPendingProtectedStart || protectedLoginRetryPending {
                return true
            }
            // Awaiting 2FA verification code (including during `.reconnecting`, stateCode == 5).
            if loginChallengePending {
                return true
            }
            // Waiting for user to allow client certificate private key in macOS Keychain.
            if awaitingCertificatePermission {
                return true
            }
            return false
        }
    }

    enum Phase: Equatable {
        case idle
        case waiting
        case installing
    }

    enum Decision: Equatable {
        case startNow(generation: UInt64)
        case deferWait(generation: UInt64)
        case joinedInFlight
    }

    private(set) var phase: Phase = .idle
    private(set) var generation: UInt64 = 0
    private var waiters: [(Result<Void, Error>) -> Void] = []

    var isPending: Bool { phase != .idle }
    var isWaiting: Bool { phase == .waiting }
    var waiterCount: Int { waiters.count }

    /// Request a service install/update. If one is already waiting or installing,
    /// `completion` joins the in-flight request without launching a duplicate install.
    func request(snapshot: Snapshot, completion: @escaping (Result<Void, Error>) -> Void) -> Decision {
        if phase != .idle {
            waiters.append(completion)
            return .joinedInFlight
        }
        generation &+= 1
        waiters.append(completion)
        if snapshot.shouldDefer {
            phase = .waiting
            return .deferWait(generation: generation)
        }
        phase = .installing
        return .startNow(generation: generation)
    }

    /// Attempt to transition a deferred update from `.waiting` into `.installing`.
    /// Returns the active generation iff the caller should now start the actual install.
    /// Idempotent: returns `nil` once already `.installing` or `.idle`.
    func tryResume(generation targetGeneration: UInt64? = nil, snapshot: Snapshot, force: Bool = false) -> UInt64? {
        guard phase == .waiting else { return nil }
        if let targetGeneration, targetGeneration != generation {
            return nil
        }
        guard force || !snapshot.shouldDefer else { return nil }
        phase = .installing
        return generation
    }

    /// Complete the in-flight update for `generation` and return all waiting
    /// completion callbacks to notify.
    func finish(generation targetGeneration: UInt64) -> [(Result<Void, Error>) -> Void] {
        guard phase != .idle, targetGeneration == generation else { return [] }
        phase = .idle
        let callbacks = waiters
        waiters.removeAll()
        return callbacks
    }
}
