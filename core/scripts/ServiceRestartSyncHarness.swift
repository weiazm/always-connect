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
    client.statusResponses = [(0, "")]
    client.heldResponses = [false]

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
    // First attempt misses (service still starting), second answers with held=true.
    clientA.statusResponses = [nil, (0, "")]
    clientA.heldResponses = [true]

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
    // first query misses (nil), retry self-updates networkHeld to false!
    let clientB = HelperClient()
    clientB.state = .disconnected
    clientB.networkHeld = true
    clientB.resettingNetwork = true
    clientB.connection = FakeXPCConnection(stale: true)
    clientB.statusResponses = [nil, (0, "")]
    clientB.heldResponses = [false]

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
    // Even if script exited 0, if restarted service reports held=true, ground truth wins.
    client.statusResponses = [(0, "")]
    client.heldResponses = [true]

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
    client.statusResponses = [nil, (0, "")]
    client.heldResponses = [false]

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
    client.statusResponses = [nil, (0, "")]
    client.heldResponses = [false]
    HelperInstaller.installHandler = { _, done in done(.success(())) }

    client.testPerformInstall()
    // performHelperInstall dispatches completion onto DispatchQueue.main.async;
    // drain the main queue briefly.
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
    // getStatus succeeds, first getNetworkHeld misses (nil), retry reads false.
    client.statusResponses = [(0, ""), (0, "")]
    client.heldResponses = [nil, false]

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
    client.statusResponses = [(0, "")]
    client.heldResponses = [nil, false]

    client.updateNetworkHeld(for: .disconnected)
    expect(client.networkHeld == true,
           "initial nil getNetworkHeld leaves networkHeld intact while retrying")
    expect(client.runNextScheduledRetry(),
           "disconnected getNetworkHeld miss schedules bounded retry with panel closed")
    expect(client.networkHeld == false,
           "bounded retry clears stale networkHeld once service answers")
}

func testRetryStopsAtCapAndStopsWhenNewResetStarts() {
    let client = HelperClient()
    client.state = .disconnected
    client.networkHeld = true
    client.resettingNetwork = true
    client.connection = FakeXPCConnection(stale: true)
    client.statusResponses = Array(repeating: nil, count: 20)

    client.testFinishReset(persistDisabled: true, confirmedCleared: false)
    var steps = 0
    while client.runNextScheduledRetry() && steps < 30 {
        steps += 1
    }
    expect(steps > 0 && steps <= 10,
           "service restart sync retries a bounded number of times then stops (steps=\(steps))")
    expect(client.probeUnavailableCalls >= 1,
           "exhausted restart sync probes unavailable reason")

    // Starting a new reset cancels any pending retries cleanly.
    let client2 = HelperClient()
    client2.state = .disconnected
    client2.networkHeld = true
    client2.resettingNetwork = true
    client2.connection = FakeXPCConnection(stale: true)
    client2.statusResponses = [nil, (0, "")]
    client2.heldResponses = [false]
    client2.testFinishReset(persistDisabled: true, confirmedCleared: false)
    let beforeCancel = client2.statusCalls
    client2.resettingNetwork = true
    client2.cancelServiceSync()
    _ = client2.runNextScheduledRetry()
    expect(client2.statusCalls == beforeCancel && client2.networkHeld == true,
           "cancelling service sync ignores pending retry work items")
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
        testRetryStopsAtCapAndStopsWhenNewResetStarts()
        if failures > 0 {
            fputs("FAILED: \(failures) assertions\n", stderr)
            exit(1)
        }
        print("ALL SERVICE RESTART SYNC CHECKS PASSED")
    }
}
