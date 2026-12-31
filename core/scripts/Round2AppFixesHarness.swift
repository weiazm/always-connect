import Foundation

@main
struct Round2AppFixesHarness {
    static var failures = 0

    static func check(_ ok: @autoclosure () -> Bool, _ message: String) {
        if ok() {
            print("ok   \(message)")
        } else {
            FileHandle.standardError.write(Data("FAIL \(message)\n".utf8))
            failures += 1
        }
    }

    static func resetEnv() -> HelperClient {
        ProfileStore.profile = Profile(server: "vpn-a.example")
        ProfileStore.settings = AppSettings(isDropProtectionOn: true, egressProtection: EgressProtection(enabled: false, tag: "stored"))
        HelperInstaller.installedHelperOutdated = false
        let c = HelperClient()
        HelperClient.shared = c
        return c
    }

    static func main() {
        // 1. R2-8D: pushDropProtection 3s timeout on a matching Helper must NOT lock helperIgnoresDropSetting = true.
        do {
            let c = resetEnv()
            ProfileStore.settings.isDropProtectionOn = false
            HelperInstaller.installedHelperOutdated = false
            c.nextAskTimesOut = true
            var done = false
            c.pushDropProtection { done = true }
            check(done, "R2-8D: pushDropProtection completion called on timeout")
            check(!c.helperIgnoresDropSetting,
                  "R2-8D: 3s timeout on matching Helper must NOT set helperIgnoresDropSetting=true")
            check(c.refreshHeldCount == 1, "R2-8D: timeout triggers refreshHeld() to reconcile UI state")

            // Outdated helper still sets helperIgnoresDropSetting when drop protection is off.
            HelperInstaller.installedHelperOutdated = true
            c.pushDropProtection()
            check(c.helperIgnoresDropSetting, "R2-8D: outdated Helper still sets helperIgnoresDropSetting when drop off")
        }

        // 2. R2-8E + R2-8C: applyEgress cancels proxyOnlyStartup AND reconciles Helper back to stored on 3s timeout.
        do {
            let c = resetEnv()
            let stored = EgressProtection(enabled: false, tag: "stored")
            let desired = EgressProtection(enabled: true, tag: "desired")
            ProfileStore.settings = AppSettings(isDropProtectionOn: true, egressProtection: stored)
            c.nextEgressRPCTimesOut = true
            var result: Bool?
            c.testApplyEgress(desired, replacing: stored) { result = $0 }
            check(c.proxyOnlyStartup.cancelCount == 1, "R2-8C: applyEgress cancels in-flight proxyOnlyStartup")
            check(result == false, "R2-8E: applyEgress reports failure on 3s timeout")
            check(ProfileStore.settings.egressProtection == stored, "R2-8E: ProfileStore keeps stored config on timeout")
            check(c.proxy.egressCalls.count == 1 && c.proxy.egressCalls[0].0.contains("\"stored\""),
                  "R2-8E: matching-Helper 3s timeout re-pushes stored egress config to reconcile Helper (calls=\(c.proxy.egressCalls.count))")
            c.proxy.egressCalls.first?.1(true)

            // Outdated helper must NOT send any compensating egress call.
            let c2 = resetEnv()
            HelperInstaller.installedHelperOutdated = true
            c2.testApplyEgress(desired, replacing: stored) { _ in }
            check(c2.proxy.egressCalls.isEmpty, "R2-8E: outdated Helper skips compensating egress call")

            // Explicit false reply (Helper rejected config) must NOT send a compensating call.
            let c3 = resetEnv()
            c3.testApplyEgress(desired, replacing: stored) { _ in }
            check(c3.proxy.egressCalls.count == 1, "R2-8E: initial egress call sent")
            c3.proxy.egressCalls[0].1(false)
            check(c3.proxy.egressCalls.count == 1, "R2-8E: explicit false reply does not send redundant rollback")
        }

        // 3. §175.4: a failed save starts the proxies-only start again that it cancelled.
        for (answer, running) in [(Bool?.none, true), (false, true), (false, false)] {
            let c = resetEnv()
            c.proxyOnlyStartup.running = running
            if answer == nil { c.nextEgressRPCTimesOut = true }
            c.testApplyEgress(EgressProtection(enabled: true, tag: "desired")) { _ in }
            if let answer { c.proxy.egressCalls[0].1(answer) }
            check(c.proxyOnlyStartup.cancelCount == 1 && c.pushDirectDomainsCount == (running ? 1 : 0),
                  "§175.4: a cancelled proxies-only start (\(running)) runs again after a save that failed (\(String(describing: answer)))")
        }

        // 4. Low-5: saveEgress failure while Helper is outdated explicitly instructs updating Helper.
        do {
            let c = resetEnv()
            HelperInstaller.installedHelperOutdated = true
            c.saveEgressOverride = { _, _, done in done(false) }
            var reply: ActionDispatcher.Reply?
            ActionDispatcher.saveEgress(EgressProtection(enabled: true), previous: nil) { reply = $0 }
            check(reply?.ok == false && reply?.message.contains("更新后台服务") == true,
                  "Low-5: outdated Helper saveEgress failure explains updating background service (got: \(reply?.message ?? "nil"))")

            HelperInstaller.installedHelperOutdated = false
            reply = nil
            ActionDispatcher.saveEgress(EgressProtection(enabled: true), previous: nil) { reply = $0 }
            check(reply?.ok == false && reply?.message == "出口保护没有改成。",
                  "Low-5: matching Helper saveEgress failure keeps standard message (got: \(reply?.message ?? "nil"))")
        }

        // 6. R2-10C: syncProxyOnly skips pushing legacy-stripped rules to a live outdated Helper.
        do {
            let c = resetEnv()
            HelperInstaller.installedHelperOutdated = true
            c.state = .connected
            c.syncProxyOnly()
            check(c.pushDirectDomainsCount == 0,
                  "R2-10C: live outdated Helper skips syncProxyOnly push to preserve tunneldns")
            c.state = .disconnected
            c.syncProxyOnly()
            check(c.pushDirectDomainsCount == 1,
                  "R2-10C: disconnected outdated Helper allows syncProxyOnly push")
            HelperInstaller.installedHelperOutdated = false
            c.state = .connected
            c.syncProxyOnly()
            check(c.pushDirectDomainsCount == 2,
                  "R2-10C: matching Helper syncs normally while connected")
        }

        // 7. MIG-07 (R2-10B): abnormal cert-relay App swap while old Helper stays in .reconnecting.
        // Candidate App must NOT call connectWithStoredCredentials() against the outdated Helper
        // (which would stamp the contradictory "网络拦截尚未确认" notice), and must surface a truthful
        // update-Helper notice instead; when already connected it must stay silent and not disturb.
        do {
            let c = resetEnv()
            HelperInstaller.installedHelperOutdated = true
            c.state = .reconnecting
            c.resumeOwnSessionIfOrphaned(stateCode: HelperClient.State.reconnecting.rawValue)
            check(c.connectCalls.isEmpty,
                  "MIG-07: outdated Helper in .reconnecting skips orphaned reconnect attempt (calls=\(c.connectCalls.count))")
            check(c.loginProtectionNotice?.contains("更新后台服务") == true
                  && c.loginProtectionNotice?.contains("网络仍处拦截") == true
                  && c.loginProtectionNotice?.contains("尚未确认") != true,
                  "MIG-07: outdated Helper in .reconnecting shows truthful held-network update notice (got: \(c.loginProtectionNotice ?? "nil"))")

            let cConn = resetEnv()
            HelperInstaller.installedHelperOutdated = true
            cConn.state = .connected
            cConn.resumeOwnSessionIfOrphaned(stateCode: HelperClient.State.connected.rawValue)
            check(cConn.connectCalls.isEmpty && cConn.loginProtectionNotice == nil,
                  "MIG-07: outdated Helper in .connected leaves live tunnel undisturbed with no false notice")

            let cMatch = resetEnv()
            HelperInstaller.installedHelperOutdated = false
            cMatch.state = .reconnecting
            cMatch.resumeOwnSessionIfOrphaned(stateCode: HelperClient.State.reconnecting.rawValue)
            check(cMatch.connectCalls == [false],
                  "MIG-07: matching Helper in .reconnecting still resumes orphaned cert-relay session")
        }

        // 8. MIG-05: updateHelperAtLaunch when outdated Helper already has an active session (code > 0)
        // must pass `false` to finishLaunchConnection so auto_connect_on_launch does NOT fire a
        // redundant startStoredConnection and stamp a false hold error onto a live connected tunnel.
        do {
            let c = resetEnv()
            HelperInstaller.installedHelperOutdated = true
            c.updateHelperAtLaunch(thenConnect: true)
            check(c.proxy.statusReplies.count == 1, "MIG-05: updateHelperAtLaunch queries Helper getStatus")
            c.proxy.statusReplies[0]((HelperClient.State.connected.rawValue, ""))
            check(c.finishLaunchConnectArgs == [false],
                  "MIG-05: active outdated Helper suppresses launch auto-connect (args=\(c.finishLaunchConnectArgs))")
        }

        if failures == 0 {
            print("ALL PASS (round2-app-fixes)")
        } else {
            FileHandle.standardError.write(Data("round2-app-fixes failures: \(failures)\n".utf8))
            exit(1)
        }
    }
}
