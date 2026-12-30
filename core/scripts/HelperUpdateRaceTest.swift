import Foundation

@main
struct HelperUpdateRaceTest {
    static var failures = 0

    static func check(_ ok: Bool, _ what: String) {
        print((ok ? "ok   " : "FAIL ") + what)
        if !ok { failures += 1 }
    }

    static func snap(
        state: Int = 0,
        preparing: Bool = false,
        pendingStart: Bool = false,
        retryPending: Bool = false,
        challenge: Bool = false,
        certPerm: Bool = false
    ) -> HelperUpdateCoordinator.Snapshot {
        HelperUpdateCoordinator.Snapshot(
            stateCode: state,
            preparingEngine: preparing,
            hasPendingProtectedStart: pendingStart,
            protectedLoginRetryPending: retryPending,
            loginChallengePending: challenge,
            awaitingCertificatePermission: certPerm
        )
    }

    static func main() {
        // 1. Deferral coverage: login_preparing, logging_in, awaiting_phone,
        //    awaiting_code during .reconnecting (state=5), awaitingCertificatePermission.
        check(snap(state: 0, preparing: true).shouldDefer, "login_preparing (preparingEngine) defers update")
        check(snap(state: 0, pendingStart: true).shouldDefer, "login_preparing (pendingProtectedStart) defers update")
        check(snap(state: 0, retryPending: true).shouldDefer, "login_preparing (protectedLoginRetryPending) defers update")
        check(snap(state: 1).shouldDefer, "connecting defers update")
        check(snap(state: 2).shouldDefer, "authenticating defers update")
        check(snap(state: 3).shouldDefer, "awaitingApproval defers update")
        check(snap(state: 5, challenge: true).shouldDefer, "reconnecting + awaiting_code defers update")
        check(snap(state: 0, certPerm: true).shouldDefer, "awaitingCertificatePermission defers update")

        // Safe states do NOT defer.
        check(!snap(state: 0).shouldDefer, "disconnected starts immediately")
        check(!snap(state: 4).shouldDefer, "connected starts immediately")
        check(!snap(state: 5).shouldDefer, "reconnecting without challenge starts immediately")

        // 2. Defer in login_preparing -> concurrent second caller joins -> auto-resumes ONCE when settled -> both notified.
        let coord = HelperUpdateCoordinator()
        var results1: [Bool] = []
        var results2: [Bool] = []
        let d1 = coord.request(snapshot: snap(state: 0, preparing: true)) { r in
            if case .success = r { results1.append(true) } else { results1.append(false) }
        }
        guard case .deferWait(let gen1) = d1 else {
            check(false, "expected deferWait during login_preparing")
            exit(1)
        }
        check(coord.isPending && coord.isWaiting, "waiting flag set while deferred")

        let d2 = coord.request(snapshot: snap(state: 0, preparing: true)) { r in
            if case .success = r { results2.append(true) } else { results2.append(false) }
        }
        check(d2 == .joinedInFlight && coord.waiterCount == 2,
              "concurrent caller while waiting joins in-flight instead of launching duplicate")

        // Still blocked while challenge is pending during reconnect: must NOT resume yet.
        check(coord.tryResume(snapshot: snap(state: 5, challenge: true)) == nil,
              "stays deferred while reconnecting waits for verification code")

        // The moment state settles to connected (4), deferred update auto-resumes immediately.
        let resumedGen = coord.tryResume(snapshot: snap(state: 4))
        check(resumedGen == gen1 && coord.phase == .installing && !coord.isWaiting,
              "deferred update auto-resumes when state settles to connected")

        // Backstop timer or another event firing later is strictly idempotent (never double-launches).
        check(coord.tryResume(generation: gen1, snapshot: snap(state: 4), force: true) == nil,
              "backstop timer after event-driven resume is idempotent (no duplicate install)")

        // Third concurrent caller arriving while installing also joins without launching a second install.
        var results3: [Bool] = []
        let d3 = coord.request(snapshot: snap(state: 4)) { r in
            if case .success = r { results3.append(true) } else { results3.append(false) }
        }
        check(d3 == .joinedInFlight && coord.waiterCount == 3,
              "concurrent caller while installing joins in-flight")

        let cbs = coord.finish(generation: gen1)
        check(cbs.count == 3 && coord.phase == .idle && !coord.isPending,
              "finish drains all 3 waiters and resets phase to idle")
        for cb in cbs { cb(.success(())) }
        check(results1 == [true] && results2 == [true] && results3 == [true],
              "all 3 concurrent callers received the single update result")

        // 3. Backstop force-resume works when login stays stuck past 2-minute cap, and failure resets to idle.
        struct DummyErr: Error {}
        var errCount = 0
        let d4 = coord.request(snapshot: snap(state: 5, challenge: true)) { r in
            if case .failure = r { errCount += 1 }
        }
        guard case .deferWait(let gen2) = d4 else {
            check(false, "expected deferWait during reconnecting challenge")
            exit(1)
        }
        check(coord.tryResume(generation: gen2, snapshot: snap(state: 5, challenge: true), force: true) == gen2,
              "backstop force-resume proceeds after cap")
        for cb in coord.finish(generation: gen2) { cb(.failure(DummyErr())) }
        check(errCount == 1 && coord.phase == .idle, "failure notifies waiter and resets to idle")

        // 4. Subsequent update after idle starts immediately in disconnected state.
        let d5 = coord.request(snapshot: snap(state: 0)) { _ in }
        if case .startNow(let gen3) = d5 {
            check(gen3 > gen2, "fresh update starts immediately once idle")
            _ = coord.finish(generation: gen3)
        } else {
            check(false, "expected startNow after reset to idle")
        }

        // 5. Launch async callback race (review-a #2): getStatus returned idle (0),
        //    but by the time the callback runs, the user already started login
        //    (preparingEngine / awaitingCertificatePermission / protectedLoginRetryPending).
        //    Passing the live snapshot MUST defer instead of starting immediately.
        let launchCases: [(String, HelperUpdateCoordinator.Snapshot)] = [
            ("launch callback while preparingEngine", snap(state: 0, preparing: true)),
            ("launch callback while pendingProtectedStart", snap(state: 0, pendingStart: true)),
            ("launch callback while protectedLoginRetryPending", snap(state: 0, retryPending: true)),
            ("launch callback while awaitingCertificatePermission", snap(state: 0, certPerm: true)),
            ("launch callback while connecting", snap(state: 1)),
        ]
        for (label, liveSnap) in launchCases {
            let c = HelperUpdateCoordinator()
            var finished = false
            let decision = c.request(snapshot: liveSnap) { _ in finished = true }
            if case .deferWait(let gen) = decision {
                check(c.isWaiting && !finished, "\(label): defers instead of interrupting active login")
                let resumed = c.tryResume(snapshot: snap(state: 0))
                check(resumed == gen && c.phase == .installing, "\(label): resumes automatically once settled")
                for cb in c.finish(generation: gen) { cb(.success(())) }
                check(finished && c.phase == .idle, "\(label): completes cleanly after resume")
            } else {
                check(false, "\(label): expected deferWait, got \(decision)")
            }
        }

        exit(failures == 0 ? 0 : 1)
    }
}
