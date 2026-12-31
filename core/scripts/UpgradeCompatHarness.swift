import Foundation

// C-06 Upgrade & mixed App/Helper compatibility harness (DESIGN §146.3, MIG-02 & MIG-03):
//   1. connected-egress-service-upgrade: VPN connected + drop protection ON + egress protection ON
//      -> service upgrade shutdown(releaseNetwork: false) keeps PF held (zero flush), sends SIGHUP
//      (no session logout / no extra phone prompt), preserves guard.json for replacement service.
//   2. connected-egress-service-adopt: replacement Helper starts in same boot -> adopts hold with
//      zero gap, re-applies egress + direct rules, reconnects, and clean manual disconnect releases.
//   3. connected-egress-app-upgrade-quit: App upgrade exits cleanly (disconnect + releaseNetwork: true)
//      -> VPN, egress protection, and PF release cleanly (exit = direct network, never traps offline).
//   4. old-app-with-new-helper: legacy App using Phase 1 methods (connect/disconnect/getStatus) +
//      legacy setDirectDomains + beginProtectedLogin without calling watchNames -> works seamlessly,
//      zero PF leak, and clean disconnect.
@main
struct UpgradeCompatHarness {
    static let root = URL(fileURLWithPath: ProcessInfo.processInfo.environment["ALWAYSCONNECT_TEST_ROOT"]!)
    static var failures = 0

    static func check(_ ok: Bool, _ what: String) {
        print((ok ? "ok   " : "FAIL ") + what)
        if !ok { failures += 1 }
    }

    static func pfLog() -> [String] {
        let text = (try? String(contentsOf: root.appendingPathComponent("pfctl.log"), encoding: .utf8)) ?? ""
        return text.split(separator: "\n").map(String.init)
    }

    static func pfFlushes() -> Int { pfLog().filter { $0.contains("-F rules") }.count }

    static func currentRules() -> String {
        (try? String(contentsOf: root.appendingPathComponent("current.rules"), encoding: .utf8)) ?? ""
    }

    static func signals() -> [String] {
        let text = (try? String(contentsOf: root.appendingPathComponent("signals.log"), encoding: .utf8)) ?? ""
        return text.split(separator: "\n").map(String.init)
    }

    static func waitFor(_ seconds: TimeInterval, _ condition: () -> Bool) -> Bool {
        let deadline = Date().addingTimeInterval(seconds)
        while Date() < deadline {
            if condition() { return true }
            usleep(50_000)
        }
        return condition()
    }

    static func sync<T>(_ body: (@escaping (T) -> Void) -> Void) -> T? {
        let done = DispatchSemaphore(value: 0)
        var value: T?
        body { value = $0; done.signal() }
        return done.wait(timeout: .now() + 10) == .timedOut ? nil : value
    }

    static func status(_ s: HelperSession) -> Int {
        sync { reply in s.getStatus { st, _ in reply(st) } } ?? -1
    }

    static func connect(_ s: HelperSession) -> Bool? {
        sync { reply in s.connect(server: "vpn.example.test", group: "", username: "staff", password: "pw", withReply: reply) }
    }

    static func disconnect(_ s: HelperSession) -> Bool {
        sync { (reply: @escaping (Bool) -> Void) in s.disconnect { reply(true) } } ?? false
    }

    static func prepareRelay(_ s: HelperSession, gateway: String) -> Bool {
        let pin = "pin-sha256:" + Data(repeating: 5, count: 32).base64EncodedString()
        let pem: String? = sync { reply in s.prepareRelay(gatewayIp: gateway, serverPin: pin, withReply: reply) }
        return !(pem ?? "").isEmpty
    }

    static func main() {
        let scenario = CommandLine.arguments.dropFirst().first ?? ""
        let session = HelperSession()
        NetworkGuard.shared.onGraceExpired = {
            session.releaseEverything(reason: NetworkGuard.Reason.appGone)
        }
        let app = "/Applications/AlwaysConnect-test.app"
        if scenario != "connected-egress-service-adopt" {
            session.harnessOwner(attached: true, appPath: app)
        }
        let sigsPath = root.appendingPathComponent("signals.log").path

        switch scenario {
        case "connected-egress-service-upgrade":
            // VPN connected + drop protection ON + egress protection ON -> service upgrade swap.
            setenv("FAKE_SIGNAL_LOG", sigsPath, 1)
            let group = EgressProtection.Group(id: 1, name: "Strict", enabled: true,
                                               sites: ["guarded.example"], expect: ["ZZ"])
            let egressJSON = String(decoding: try! JSONEncoder().encode(EgressProtection(enabled: true, groups: [group])), as: UTF8.self)
            check(prepareRelay(session, gateway: "198.51.100.7"), "upgrade: relay prepared")
            check(connect(session) == true && waitFor(10) { status(session) == 4 }, "upgrade: VPN connected")
            check(sync { session.setEgressProtection(egressJSON, withReply: $0) } == true, "upgrade: egress enabled while connected")
            check(NetworkGuard.shared.isHoldingLocked, "upgrade: PF held before service swap")
            let flushesBefore = pfFlushes()

            // Service update SIGTERM -> shutdown(releaseNetwork: false).
            session.shutdown(releaseNetwork: false)
            check(pfFlushes() == flushesBefore && NetworkGuard.shared.isHoldingLocked,
                  "upgrade: V1 PF stayed held with zero flush during connected+egress service swap")
            check(waitFor(5) { signals().contains("HUP") },
                  "upgrade: V5 openconnect received SIGHUP instead of logout SIGTERM (got \(signals()))")
            check(!signals().contains("TERM"), "upgrade: V5 openconnect did not receive SIGTERM")
            let guardFile = root.appendingPathComponent("support/guard.json")
            check(FileManager.default.fileExists(atPath: guardFile.path),
                  "upgrade: guard.json preserved on disk for replacement service")

        case "connected-egress-service-adopt":
            // Replacement Helper starts in same boot after connected+egress swap.
            let guardFile = root.appendingPathComponent("support/guard.json")
            let record = NetworkGuard.Record(
                bootSession: BootSession.id ?? "", token: "1001", holder: "own:9", connected: true,
                inputs: .init(tunnelIf: "utun99", gatewayIps: ["198.51.100.7"], physicalIf: "en0",
                              allowNetworks: ["192.168.1.0/24"], directTable: true))
            try! FileManager.default.createDirectory(at: guardFile.deletingLastPathComponent(),
                                                     withIntermediateDirectories: true)
            try! JSONEncoder().encode(record).write(to: guardFile)
            NetworkGuard.shared.adoptAtStart()
            session.harnessOwner(attached: true, appPath: app)
            check(NetworkGuard.shared.isHoldingLocked && currentRules().contains("block drop out quick all"),
                  "adopt: V1 replacement service adopted blocking PF with zero gap")
            // Re-push egress + direct rules and reconnect.
            let group = EgressProtection.Group(id: 1, name: "Strict", enabled: true,
                                               sites: ["guarded.example"], expect: ["ZZ"])
            let egressJSON = String(decoding: try! JSONEncoder().encode(EgressProtection(enabled: true, groups: [group])), as: UTF8.self)
            check(sync { session.setDirectRuleText("direct.example\n", withReply: $0) } == true, "adopt: direct rules re-pushed")
            check(sync { session.setEgressProtection(egressJSON, withReply: $0) } == true, "adopt: egress re-pushed")
            check(disconnect(session), "adopt: V2/V4 disconnect releases cleanly")
            usleep(200_000)
            check(!NetworkGuard.shared.isHoldingLocked && !CLIOrchestrator.localNetworkHeldLocked(),
                  "adopt: V2 no held state left after manual disconnect")

        case "connected-egress-app-upgrade-quit":
            // App upgrade normal quit: VPN connected + drop protection + egress -> disconnect & releaseNetwork: true.
            let group = EgressProtection.Group(id: 1, name: "Strict", enabled: true,
                                               sites: ["guarded.example"], expect: ["ZZ"])
            let egressJSON = String(decoding: try! JSONEncoder().encode(EgressProtection(enabled: true, groups: [group])), as: UTF8.self)
            check(prepareRelay(session, gateway: "198.51.100.7"), "app-upgrade: relay prepared")
            check(connect(session) == true && waitFor(10) { status(session) == 4 }, "app-upgrade: VPN connected")
            check(sync { session.setEgressProtection(egressJSON, withReply: $0) } == true, "app-upgrade: egress enabled")
            check(disconnect(session), "app-upgrade: normal quit disconnect replied")
            session.shutdown(releaseNetwork: true)
            usleep(200_000)
            check(!NetworkGuard.shared.isHoldingLocked && !CLIOrchestrator.localNetworkHeldLocked(),
                  "app-upgrade: V2 exit = direct network, zero PF or held state left behind")

        case "old-app-with-new-helper":
            // Old App talking to new Helper: uses legacy setDirectDomains, legacy beginProtectedLogin,
            // and Phase 1 connect/getStatus/disconnect, and NEVER subscribes to watchNames.
            check(sync { session.setDirectDomains(["legacy-direct.example"], withReply: $0) } == true,
                  "old-app: legacy setDirectDomains accepted by new Helper")
            let beginOk: Bool? = sync { reply in
                session.beginProtectedLogin("vpn.example.test", candidate: "198.51.100.7") { ok, _, _ in reply(ok) }
            }
            check(beginOk == true && NetworkGuard.shared.isHoldingLocked,
                  "old-app: legacy beginProtectedLogin installs fail-closed login hold")
            check(connect(session) == true && waitFor(10) { status(session) == 4 },
                  "old-app: Phase 1 connect reaches Connected")
            let st: (Int, String)? = sync { reply in session.getStatus { code, detail in reply((code, detail)) } }
            check(st?.0 == 4, "old-app: Phase 1 getStatus reports Connected")
            check(disconnect(session), "old-app: Phase 1 disconnect replied")
            usleep(200_000)
            check(!NetworkGuard.shared.isHoldingLocked && !CLIOrchestrator.localNetworkHeldLocked(),
                  "old-app: V2 clean direct release")

        default:
            print("unknown scenario: \(scenario)")
            failures += 1
        }
        ProcessSweep.terminateDescendants(grace: 1)
        exit(failures == 0 ? 0 : 1)
    }
}
