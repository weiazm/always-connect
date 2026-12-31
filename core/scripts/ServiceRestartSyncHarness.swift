import Foundation

var failures = 0
func expect(_ cond: Bool, _ msg: String) {
    if !cond {
        fputs("FAIL: \(msg)\n", stderr)
        failures += 1
    } else {
        print("PASS: \(msg)")
    }
}

func testNetworkResetRestoredInvalidatesStaleConnectionAndUpdatesHeld() {
    let client = HelperClient()
    client.state = .disconnected
    client.networkHeld = true
    client.resettingNetwork = true
    client.connection = FakeXPCConnection(stale: true)
    client.statusResponses = [.value((0, ""))]
    client.heldResponses = [.value(false)]

    client.testFinishReset(persistDisabled: true, confirmedCleared: true)

    expect(client.resetConnectionCalls >= 1,
           "networkResetFinished(confirmedCleared: true) resets stale pre-bootout connection first")
    expect(client.staleConnectionHits == 0,
           "networkResetFinished(confirmedCleared: true) must never send RPCs on pre-bootout connection")
    expect(client.networkHeld == false,
           "networkResetFinished(confirmedCleared: true) clears networkHeld")
    expect(client.pushDirectDomainsCalls == 1,
           "networkResetFinished pushes direct domains to restarted service")
}

func testNetworkResetFailedDoesNotLieAndRetriesUntilServiceAnswers() {
    // Case A: Script failed while PF is STILL blocking -> must NOT lie, stays true.
    let clientA = HelperClient()
    clientA.state = .disconnected
    clientA.networkHeld = true
    clientA.resettingNetwork = true
    clientA.connection = FakeXPCConnection(stale: true)
    clientA.statusResponses = [.transportError, .value((0, ""))]
    clientA.heldResponses = [.value(true)]

    clientA.testFinishReset(persistDisabled: true, confirmedCleared: false)
    expect(clientA.staleConnectionHits == 0,
           "networkResetFinished(confirmedCleared: false) resets stale connection before first query")
    expect(clientA.networkHeld == true,
           "failed recovery script must NOT optimistically clear networkHeld while service has not answered")
    expect(!clientA.scheduledDelays.isEmpty,
           "failed first status query after reset schedules background retry with panel closed")
    _ = clientA.runNextScheduledRetry()
    expect(clientA.networkHeld == true,
           "when restarted service reports held=true after failed script, networkHeld remains true")
    expect(clientA.scheduledDelays.isEmpty,
           "retry stops once service confirms authoritative status + held")

    // Case B: Script exited non-zero after PF was already cleared -> starts true,
    // first query misses, retry self-updates networkHeld to false!
    let clientB = HelperClient()
    clientB.state = .disconnected
    clientB.networkHeld = true
    clientB.resettingNetwork = true
    clientB.connection = FakeXPCConnection(stale: true)
    clientB.statusResponses = [.transportError, .value((0, ""))]
    clientB.heldResponses = [.value(false)]

    clientB.testFinishReset(persistDisabled: true, confirmedCleared: false)
    expect(clientB.networkHeld == true,
           "before service answers, failed recovery keeps networkHeld=true (never lies)")
    expect(clientB.runNextScheduledRetry(),
           "first miss during service restart triggers scheduled retry")
    expect(clientB.networkHeld == false,
           "retry reads authoritative held=false and self-updates networkHeld with panel closed")
}

func testNetworkResetRestoredStillRespectsAuthoritativeHeldTrue() {
    let client = HelperClient()
    client.state = .disconnected
    client.networkHeld = true
    client.resettingNetwork = true
    client.connection = FakeXPCConnection(stale: true)
    client.statusResponses = [.value((0, ""))]
    client.heldResponses = [.value(true)]

    client.testFinishReset(persistDisabled: true, confirmedCleared: true)
    expect(client.networkHeld == true,
           "authoritative held=true from restarted service overrides optimistic clear")
}

func testForcedRestoreUsesUnifiedRestartSync() {
    let client = HelperClient()
    client.state = .disconnected
    client.networkHeld = true
    client.resettingNetwork = true
    client.connection = FakeXPCConnection(stale: true)
    client.statusResponses = [.transportError, .value((0, ""))]
    client.heldResponses = [.value(false)]

    client.testForcedRestoreDone(confirmedCleared: false)
    expect(client.staleConnectionHits == 0,
           "forcedRestoreDone resets stale connection before querying")
    expect(client.networkHeld == true,
           "forcedRestoreDone(confirmedCleared: false) does not clear networkHeld before service answers")
    expect(client.runNextScheduledRetry(),
           "forcedRestoreDone retries when first query misses during restart")
    expect(client.networkHeld == false,
           "forcedRestoreDone self-updates networkHeld once restarted service answers")
}

func testHelperInstallWhileDisconnectedResetsConnectionAndRetries() {
    let client = HelperClient()
    client.state = .disconnected
    client.networkHeld = true
    client.connection = FakeXPCConnection(stale: true)
    client.statusResponses = [.transportError, .value((0, ""))]
    client.heldResponses = [.value(false)]
    HelperInstaller.installHandler = { _, done in done(.success(())) }

    client.testPerformInstall()
    RunLoop.main.run(until: Date().addingTimeInterval(0.05))

    expect(client.staleConnectionHits == 0,
           "performHelperInstall resets stale pre-bootout connection after upgrade")
    expect(client.runNextScheduledRetry(),
           "performHelperInstall retries when first status query misses after upgrade")
    expect(client.networkHeld == false,
           "performHelperInstall updates networkHeld once upgraded service answers")
}

func testCrashRestartRecoveryRetriesWhenGetNetworkHeldMisses() {
    let client = HelperClient()
    client.state = .disconnected
    client.networkHeld = true
    client.connection = FakeXPCConnection(stale: false)
    client.statusResponses = [.value((0, "")), .value((0, ""))]
    client.heldResponses = [.timedOut, .value(false)]

    client.testRecoverAfterInterruption(wasActive: false)
    expect(client.networkHeld == true,
           "before held reply arrives, networkHeld stays true")
    expect(client.runNextScheduledRetry(),
           "recoverAfterInterruption retries when getNetworkHeld misses after crash restart")
    expect(client.networkHeld == false,
           "recoverAfterInterruption self-updates networkHeld once retry reads false")
}

func testUpdateNetworkHeldMissWhileDisconnectedTriggersRetry() {
    let client = HelperClient()
    client.state = .disconnected
    client.networkHeld = true
    client.connection = FakeXPCConnection(stale: false)
    client.statusResponses = [.value((0, ""))]
    client.heldResponses = [.timedOut, .value(false)]

    client.updateNetworkHeld(for: .disconnected)
    expect(client.networkHeld == true,
           "initial timedOut getNetworkHeld leaves networkHeld intact while retrying")
    expect(client.runNextScheduledRetry(),
           "disconnected getNetworkHeld miss schedules bounded retry with panel closed")
    expect(client.networkHeld == false,
           "bounded retry clears stale networkHeld once service answers")
}

func testBusyServiceSlowReplyKeepsConnectionAliveWithoutOwnerGone() {
    // Helper is alive under high load (takes 4 s to answer, causing 3 s timeout).
    // App MUST keep the live XPC connection so Helper never fires removeClient/ownerGone
    // (which would drop proxy-only and tear down DTLS / start 2-min grace).
    var removeClientCalls = 0
    var proxyOnlyWanted = true
    var dtlsChannelActive = true
    let liveConn = FakeXPCConnection(stale: false) {
        removeClientCalls += 1
        proxyOnlyWanted = false
        dtlsChannelActive = false
    }

    let client = HelperClient()
    client.state = .reconnecting
    client.networkHeld = true
    client.connection = liveConn
    // 1st updateNetworkHeld times out; sync attempt 1 getStatus times out (busy 4 s);
    // attempt 2 answers connected (state=4) on the SAME connection.
    client.heldResponses = [.timedOut]
    client.statusResponses = [.timedOut, .value((4, ""))]

    client.updateNetworkHeld(for: .reconnecting)
    expect(client.runNextScheduledRetry(), "busy service timeout triggers retry")
    expect(client.resetConnectionCalls == 0,
           "busy service 3 s timeout in attemptServiceSync must NOT call resetConnection()")
    expect(!liveConn.invalidated && client.connection === liveConn,
           "live XPC connection stays intact across busy-service timeout")
    expect(removeClientCalls == 0,
           "Helper removeClient/ownerGone is never triggered by slow reply")
    expect(proxyOnlyWanted && dtlsChannelActive,
           "proxy-only stays enabled and DTLS channel stays intact on slow reply")
    expect(client.runNextScheduledRetry(), "second retry runs after busy service catches up")
    expect(client.state == .connected && client.networkHeld == false,
           "sync completes cleanly once busy service answers")
    expect(removeClientCalls == 0 && proxyOnlyWanted && dtlsChannelActive,
           "slow 4 s reply completes with zero disconnect/ownerGone side effects")

    // Also verify waitUntilServiceAnswers never tears down a live connection on timeout.
    var waitRemoveClient = 0
    let liveWaitConn = FakeXPCConnection(stale: false) { waitRemoveClient += 1 }
    let waiter = HelperClient()
    waiter.connection = liveWaitConn
    waiter.statusResponses = [.timedOut, .value((0, ""))]
    var waitResult: Bool?
    waiter.waitUntilServiceAnswers(deadline: waiter.nowDate.addingTimeInterval(10)) { waitResult = $0 }
    expect(waiter.resetConnectionCalls == 0 && waitRemoveClient == 0 && !liveWaitConn.invalidated,
           "waitUntilServiceAnswers timeout must NOT invalidate live connection")
    expect(waiter.runNextScheduledRetry(), "waitUntilServiceAnswers schedules retry after timeout")
    expect(waitResult == true && waitRemoveClient == 0,
           "waitUntilServiceAnswers succeeds on existing connection once busy service replies")
}

func testWaitUntilServiceAnswersPacesImmediateTransportErrors() {
    // Unregistered service: every getStatus immediately fails with .transportError.
    // Must pace retries by >= 0.5 s so 10 s window performs at most 21 attempts (never spins).
    let client = HelperClient()
    client.connection = FakeXPCConnection(stale: false)
    client.statusResponses = Array(repeating: .transportError, count: 100)
    let deadline = client.nowDate.addingTimeInterval(10)
    var finished: Bool?
    var observedDelays: [TimeInterval] = []

    client.waitUntilServiceAnswers(deadline: deadline) { finished = $0 }
    var steps = 0
    while !client.scheduledDelays.isEmpty && steps < 50 {
        let (delay, work) = client.scheduledDelays.removeFirst()
        observedDelays.append(delay)
        client.nowDate = client.nowDate.addingTimeInterval(delay)
        steps += 1
        work()
    }

    expect(finished == false,
           "waitUntilServiceAnswers finishes with false at 10 s deadline when service is unregistered")
    expect(!observedDelays.isEmpty && observedDelays.allSatisfy { $0 >= 0.5 },
           "every waitUntilServiceAnswers retry delay on transportError is >= 0.5 s (min=\(observedDelays.min() ?? -1))")
    expect(client.statusCalls <= 21,
           "unregistered service retries in 10 s are bounded at <= 21 (got \(client.statusCalls))")
}

func testRetryStopsAtCapAndStopsWhenNewResetStarts() {
    let client = HelperClient()
    client.state = .disconnected
    client.networkHeld = true
    client.resettingNetwork = true
    client.connection = FakeXPCConnection(stale: true)
    client.statusResponses = Array(repeating: .transportError, count: 20)

    client.testFinishReset(persistDisabled: true, confirmedCleared: false)
    var steps = 0
    while client.runNextScheduledRetry() && steps < 30 {
        steps += 1
    }
    expect(steps > 0 && steps <= 10,
           "service restart sync retries a bounded number of times then stops (steps=\(steps))")
    expect(client.probeUnavailableCalls >= 1,
           "exhausted restart sync probes unavailable reason")

    let client2 = HelperClient()
    client2.state = .disconnected
    client2.networkHeld = true
    client2.resettingNetwork = true
    client2.connection = FakeXPCConnection(stale: true)
    client2.statusResponses = [.transportError, .value((0, ""))]
    client2.heldResponses = [.value(false)]
    client2.testFinishReset(persistDisabled: true, confirmedCleared: false)
    let beforeCancel = client2.statusCalls
    client2.resettingNetwork = true
    client2.cancelServiceSync()
    _ = client2.runNextScheduledRetry()
    expect(client2.statusCalls == beforeCancel && client2.networkHeld == true,
           "cancelling service sync ignores pending retry work items")
}

/// R2-11C (DESIGN §153.3): the background service crashes while Cisco is off
/// (proxies only, or a held network) and takes a while to come back.
func testDisconnectedCrashRecoveryKeepsAskingUntilTheServiceAnswers() {
    func run(_ client: HelperClient) -> TimeInterval {
        client.scheduleRestartRecovery(wasActive: false)
        var elapsed: TimeInterval = 0
        while !client.recoverySteps.isEmpty, elapsed < 120 {
            let (delay, work) = client.recoverySteps.removeFirst()
            elapsed += delay
            work()
        }
        return elapsed
    }
    let client = HelperClient()
    client.state = .disconnected
    client.helperAvailable = false
    client.statusResponses = [.transportError, .timedOut, .transportError, .value((0, ""))]
    _ = run(client)
    expect(client.statusCalls == 4, "a disconnected crash recovery asks again until the service answers (\(client.statusCalls))")
    expect(client.helperAvailable && !client.restartRecoveryPending, "the answer ends the recovery")
    expect(client.pushDirectDomainsCalls == 1, "rules and proxies are sent to the restarted service once")

    let silent = HelperClient()
    silent.state = .disconnected
    silent.statusResponses = Array(repeating: .timedOut, count: 20)
    let elapsed = run(silent)
    expect(silent.statusCalls == 6 && elapsed < 60, "a service that never answers is asked 6 times, then left (\(silent.statusCalls), \(elapsed) s)")
    expect(!silent.restartRecoveryPending && silent.recoverySteps.isEmpty, "nothing keeps running afterwards")
}

@main
struct Main {
    static func main() {
        testNetworkResetRestoredInvalidatesStaleConnectionAndUpdatesHeld()
        testNetworkResetFailedDoesNotLieAndRetriesUntilServiceAnswers()
        testNetworkResetRestoredStillRespectsAuthoritativeHeldTrue()
        testForcedRestoreUsesUnifiedRestartSync()
        testHelperInstallWhileDisconnectedResetsConnectionAndRetries()
        testCrashRestartRecoveryRetriesWhenGetNetworkHeldMisses()
        testUpdateNetworkHeldMissWhileDisconnectedTriggersRetry()
        testBusyServiceSlowReplyKeepsConnectionAliveWithoutOwnerGone()
        testWaitUntilServiceAnswersPacesImmediateTransportErrors()
        testRetryStopsAtCapAndStopsWhenNewResetStarts()
        testDisconnectedCrashRecoveryKeepsAskingUntilTheServiceAnswers()
        if failures > 0 {
            fputs("FAILED: \(failures) assertions\n", stderr)
            exit(1)
        }
        print("ALL SERVICE RESTART SYNC CHECKS PASSED")
    }
}
