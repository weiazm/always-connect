import Foundation
import Security

@main
enum LoginGatewayHarness {
    static func check(_ condition: @autoclosure () -> Bool, _ label: String) {
        guard condition() else {
            FileHandle.standardError.write(Data("FAIL \(label)\n".utf8))
            exit(1)
        }
        print("PASS \(label)")
    }

    static func waitFor(_ condition: () -> Bool) -> Bool {
        let deadline = DispatchTime.now() + .seconds(2)
        while !condition() && DispatchTime.now() < deadline {
            RunLoop.main.run(until: Date(timeIntervalSinceNow: 0.01))
        }
        return condition()
    }

    static func prepared(_ target: GatewayAddress, anchor: SecCertificate?, expected: (String?, Bool),
                         intent: GatewayAddress? = nil,
                         failures: [LoginGatewayPreparation.Status] = [.unavailable], label: String) {
        let preparation = LoginGatewayPreparation()
        let finished = DispatchSemaphore(value: 0)
        preparation.onTestFinish = { finished.signal() }
        preparation.testAnchor = anchor
        preparation.confirmDirect()
        check(preparation.prepareWhileDirect(target) == .preparing, "\(label) starts preparing")
        check(finished.wait(timeout: .now() + 3) == .success, "\(label) finishes")
        let states: [LoginGatewayPreparation.Status] = expected.0 != nil ? [.ready]
            : expected.1 || intent != nil ? [.certificateRejected] : failures
        let observed = preparation.status(for: target)
        check(states.contains(observed), "\(label) reports the right preparation state (\(observed))")
        check(preparation.takeResultForIntent(intent ?? target) == expected, label)
        check(preparation.takeResultForIntent(target) == (nil, false), "\(label) cannot be reused")
    }

    static func main() throws {
        let args = CommandLine.arguments
        let anchorData = try Data(contentsOf: URL(fileURLWithPath: args[1]))
        let anchor = SecCertificateCreateWithData(nil, anchorData as CFData)!
        let gateway = GatewayAddress("https://localhost:\(args[2])/profile")!
        let wrongName = GatewayAddress("https://127.0.0.1:\(args[2])")!
        let stalled = GatewayAddress("https://127.0.0.1:\(args[3])")!
        let mutualTLS = GatewayAddress("https://localhost:\(args[4])")!
        let delayed = GatewayAddress("https://localhost:\(args[5])")!
        let support = URL(fileURLWithPath: args[6])
        let redirectPort = args[7]
        let redirectEntry = GatewayAddress("https://localhost:\(redirectPort)")!
        let badRedirectEntry = GatewayAddress("https://localhost:\(args[8])")!

        prepared(gateway, anchor: anchor, expected: ("127.0.0.1", false),
                 label: "trusted hostname gives the numeric IPv4 TLS peer")
        prepared(wrongName, anchor: anchor, expected: (nil, true), label: "wrong hostname reports trust rejection without an address")
        prepared(gateway, anchor: nil, expected: (nil, true), label: "untrusted issuer reports trust rejection without an address")
        prepared(wrongName, anchor: anchor, expected: (nil, false), intent: gateway,
                 label: "a rejection is unavailable to a different hostname")
        prepared(wrongName, anchor: anchor, expected: (nil, false), intent: stalled,
                 label: "a rejection is unavailable to a different port")
        prepared(mutualTLS, anchor: anchor, expected: (nil, false), failures: [.unavailable],
                 label: "failure to present a client certificate is not a server trust rejection")
        prepared(delayed, anchor: nil, expected: (nil, false), failures: [.timedOut],
                 label: "a server responding with TLS after the deadline does not report rejection")
        check(LoginGatewayCache.lookup(in: support, target: gateway).isEmpty, "preparation has no persistent side effect")
        check(LoginGatewayCache.rememberConnected(in: support, target: gateway, peer: "192.0.2.8"), "service records a synthetic connected peer")
        check(LoginGatewayCache.lookup(in: support, target: gateway) == ["192.0.2.8"], "service reads back only the synthetic connected peer")

        let preparation = LoginGatewayPreparation()
        preparation.prepareWhileDirect(gateway)
        check(preparation.takeForIntent(gateway) == nil, "preparation starts disabled")
        preparation.confirmDirect()
        let finished = DispatchSemaphore(value: 0)
        preparation.onTestFinish = { finished.signal() }
        preparation.prepareWhileDirect(stalled)
        let began = DispatchTime.now()
        check(preparation.takeResultForIntent(stalled) == (nil, false), "connection intent consumes no pending result")
        check(DispatchTime.now().uptimeNanoseconds - began.uptimeNanoseconds < 250_000_000, "connection intent does not wait for TLS")
        preparation.prepareWhileDirect(gateway)
        check(finished.wait(timeout: .now() + .milliseconds(2200)) == .timedOut, "cancelled transport cannot finish or start another preparation")

        preparation.confirmDirect()
        preparation.prepareWhileDirect(stalled)
        check(finished.wait(timeout: .now() + .milliseconds(2400)) == .success, "a silent server reaches the two-second deadline")
        check(preparation.takeResultForIntent(stalled) == (nil, false), "timeout supplies neither an address nor a rejection")

        preparation.testAnchor = anchor
        preparation.confirmDirect()
        preparation.prepareWhileDirect(wrongName)
        check(finished.wait(timeout: .now() + 3) == .success, "rejection is ready before cancellation")
        preparation.cancel()
        check(preparation.takeResultForIntent(wrongName) == (nil, false), "cancellation discards a ready rejection")

        preparation.confirmDirect()
        preparation.prepareWhileDirect(gateway)
        check(finished.wait(timeout: .now() + 3) == .success, "trusted TLS is ready after cancellation")
        check(preparation.takeForIntent(gateway) == "127.0.0.1", "address-only callers still receive the candidate")

        let joining = LoginGatewayPreparation()
        var starts = 0
        var passiveReplies = 0
        var joinedReplies = 0
        joining.onTestStart = { starts += 1 }
        joining.confirmDirect()
        joining.prepareWhileDirect(stalled) { passiveReplies += 1 }
        let joinTime = DispatchTime.now()
        let joined = joining.prepareWhileDirect(stalled,
                                                deadline: joinTime + .milliseconds(200)) { joinedReplies += 1 }
        check(joined == .preparing && starts == 1, "joining a live lookup reuses the same TLS transport")
        check(waitFor { joinedReplies == 1 }, "only the new observer receives completion")
        check(DispatchTime.now().uptimeNanoseconds - joinTime.uptimeNanoseconds < 1_200_000_000,
              "joining a lookup can shorten its deadline")
        check(passiveReplies == 0 && joining.status(for: stalled) == .timedOut,
              "timeout retires the transport without an address or a passive callback")
        check(joining.takeResultForIntent(stalled) == (nil, false), "expired transport cannot supply a late result")

        joining.confirmDirect()
        joining.testAnchor = anchor
        joining.prepareWhileDirect(stalled) { passiveReplies += 1 }
        joining.prepareWhileDirect(gateway) { joinedReplies += 1 }
        check(waitFor { joinedReplies == 2 }, "replacement target completes its own preparation")
        check(passiveReplies == 0 && starts == 3 && joining.takeForIntent(gateway) == "127.0.0.1",
              "moving to a different target retires the old callback and returns its own address")

        let redirectPrep = LoginGatewayPreparation()
        let redirectDone = DispatchSemaphore(value: 0)
        redirectPrep.onTestFinish = { redirectDone.signal() }
        redirectPrep.testAnchor = anchor
        redirectPrep.confirmDirect()
        check(redirectPrep.prepareWhileDirect(redirectEntry) == .preparing,
              "redirect gateway starts preparing")
        check(redirectDone.wait(timeout: .now() + 3) == .success, "redirect gateway finishes")
        let landed = redirectPrep.takeLandingForIntent(redirectEntry)
        check(landed.address == "127.0.0.1" && landed.server == "127.0.0.1:\(redirectPort)" && !landed.certificateRejected,
              "trusted HTTPS 302 redirect verifies and returns the landing server and peer")

        prepared(badRedirectEntry, anchor: anchor, expected: (nil, true),
                 label: "HTTPS 302 redirect to a host with an untrusted certificate fails closed")

        for port in [args[9], args[10], args[8]] {
            let entry = GatewayAddress("localhost:\(port)")!
            redirectPrep.confirmDirect()
            check(redirectPrep.prepareWhileDirect(entry, deadline: .now() + LoginGatewayPreparation.directLoginBudget,
                                                  directLogin: true, completion: nil) == .preparing,
                  "unprotected login starts a fresh probe")
            check(redirectDone.wait(timeout: .now() + 11) == .success, "unprotected probe finishes")
            let result = redirectPrep.takeLandingForIntent(entry)
            if port == args[9] {
                check(result.redirected && result.address == "127.0.0.1" && result.server == "127.0.0.1:\(port)",
                      "unprotected login follows a slow 302 beyond both protected time limits")
            } else {
                check(result.redirected && result.certificateRejected && result.server == nil && result.address == nil,
                      "different leaf or wrong hostname cannot become a login destination")
            }
        }

        let defaultTarget = GatewayAddress("https://entry.example.test:\(redirectPort)")!
        let plainCandidate = LoginGatewayCache.parsePreparedCandidate("198.51.100.9", defaultTarget: defaultTarget) { $0 == "198.51.100.9" }
        check(plainCandidate?.peer == "198.51.100.9" && plainCandidate?.target == defaultTarget,
              "plain prepared candidate preserves configured target")
        let redirectedCandidate = LoginGatewayCache.parsePreparedCandidate("198.51.100.13@node-3.example.test:\(redirectPort)", defaultTarget: defaultTarget) { $0 == "198.51.100.13" }
        check(redirectedCandidate?.peer == "198.51.100.13" && redirectedCandidate?.target.host == "node-3.example.test",
              "redirected prepared candidate carries the verified landing target")
        let wrongPortCandidate = LoginGatewayCache.parsePreparedCandidate("198.51.100.13@node-3.example.test:443", defaultTarget: defaultTarget) { $0 == "198.51.100.13" }
        check(wrongPortCandidate == nil, "redirected prepared candidate with mismatched port is rejected")
        let multiCandidate = LoginGatewayCache.parsePreparedCandidate("198.51.100.9,198.51.100.10@node-3.example.test:\(redirectPort)", defaultTarget: defaultTarget) { $0.hasPrefix("198.51.100.") }
        check(multiCandidate?.peers == ["198.51.100.9", "198.51.100.10"] && multiCandidate?.target.host == "node-3.example.test",
              "multi-address prepared candidate keeps every valid peer")
        let badMulti = LoginGatewayCache.parsePreparedCandidate("198.51.100.9,bad-ip", defaultTarget: defaultTarget) { $0.hasPrefix("198.51.100.") }
        check(badMulti == nil, "multi-address candidate with any invalid peer is rejected")

        // F-08: extra addresses returned by DNS must pass the same TLS check; unreachable ones are excluded.
        let multiPrep = LoginGatewayPreparation()
        let multiDone = DispatchSemaphore(value: 0)
        multiPrep.onTestFinish = { multiDone.signal() }
        multiPrep.testAnchor = anchor
        multiPrep.testResolveAll = { _, _ in ["127.0.0.1", "192.0.2.250"] }
        multiPrep.confirmDirect()
        check(multiPrep.prepareWhileDirect(gateway) == .preparing, "multi-peer preparation starts")
        check(multiDone.wait(timeout: .now() + 3) == .success, "multi-peer preparation finishes within budget")
        let multiResult = multiPrep.takeLandingForIntent(gateway)
        check(multiResult.addresses == ["127.0.0.1"], "unverified/unreachable extra DNS peer is never admitted (\(multiResult.addresses))")

        // F-14: gateways that hang up, reset, refuse or require a client cert end the look promptly instead of waiting 10 s.
        for (name, port) in [("hangup", args[11]), ("reset", args[12]), ("refused", args[13]), ("mutual-tls", args[4])] {
            let entry = GatewayAddress("localhost:\(port)")!
            let fastPrep = LoginGatewayPreparation()
            let fastDone = DispatchSemaphore(value: 0)
            fastPrep.onTestFinish = { fastDone.signal() }
            fastPrep.testAnchor = anchor
            fastPrep.confirmDirect()
            let start = DispatchTime.now()
            check(fastPrep.prepareWhileDirect(entry, deadline: start + LoginGatewayPreparation.directLoginBudget,
                                              directLogin: true, completion: nil) == .preparing,
                  "direct look against \(name) starts")
            check(fastDone.wait(timeout: .now() + 3) == .success,
                  "direct look against \(name) finishes promptly without waiting 10 s")
            let elapsedMs = (DispatchTime.now().uptimeNanoseconds - start.uptimeNanoseconds) / 1_000_000
            let state = fastPrep.status(for: entry)
            let taken = fastPrep.takeLandingForIntent(entry)
            check(elapsedMs < 3000 && state == .unavailable && taken.address == nil && !taken.certificateRejected,
                  "direct look against \(name) ends unavailable in \(elapsedMs)ms (state=\(state))")
        }
    }
}
