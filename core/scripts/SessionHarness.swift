import Foundation

// scripts/session-test.sh: drives the background service's session
// object (HelperSession, the network gate, the openconnect engine) directly,
// with a logging pfctl stand-in and fake-openconnect under
// ALWAYSCONNECT_TEST_ROOT (Sources/Helper/TestSeam.swift). No real pf,
// routes or VPN are touched. One scenario per process.
@main
struct SessionHarness {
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

    static func waitFor(_ seconds: TimeInterval, _ condition: () -> Bool) -> Bool {
        let deadline = Date().addingTimeInterval(seconds)
        while Date() < deadline {
            if condition() { return true }
            usleep(100_000)
        }
        return condition()
    }

    static func sync<T>(_ body: (@escaping (T) -> Void) -> Void) -> T? {
        let done = DispatchSemaphore(value: 0)
        var value: T?
        body { value = $0; done.signal() }
        return done.wait(timeout: .now() + 10) == .timedOut ? nil : value
    }

    static func connect(_ s: HelperSession) -> Bool? {
        sync { reply in s.connect(server: "vpn.example.test", group: "", username: "u", password: "p", withReply: reply) }
    }

    static func disconnect(_ s: HelperSession) -> Bool {
        sync { (reply: @escaping (Bool) -> Void) in s.disconnect { reply(true) } } ?? false
    }

    /// A protected login as the App leaves it when it crashes before the
    /// tunnel is up: the strict set of a current holder.
    static func arm() -> Bool {
        let firewall = NetworkGuard.shared
        firewall.supersedeOwnHolders()
        return firewall.installLogin(holder: firewall.newOwnHolder(), physical: "en0",
                                     gateways: ["198.51.100.7"], port: 443, verify: true) == nil
            && firewall.isHoldingLocked
    }

    static func status(_ s: HelperSession) -> Int {
        sync { reply in s.getStatus { state, _ in reply(state) } } ?? -1
    }

    static func statusDetail(_ s: HelperSession) -> String {
        sync { reply in s.getStatus { _, detail in reply(detail) } } ?? ""
    }

    static func loads() -> Int { pfLog().filter { $0.contains(" -f ") }.count }

    /// The released end state: our anchor flushed after its last load,
    /// every pf enable reference given back, nothing left on disk that
    /// says "held", and it stays that way.
    static func assertReleased(_ label: String, adoptedReferences: Int = 0) {
        usleep(300_000)
        let log = pfLog()
        let lastLoad = log.lastIndex { $0.contains(" -f ") } ?? -1
        let lastFlush = log.lastIndex { $0.contains("-F rules") } ?? -1
        check(lastFlush > lastLoad, "\(label): anchor flushed after its last load")
        let enables = log.filter { $0 == "-E" }.count
        let releases = log.filter { $0.hasPrefix("-X ") }.count
        check(enables + adoptedReferences == releases,
              "\(label): pf enable references given back (\(enables) -E + \(adoptedReferences) adopted, \(releases) -X)")
        check(!CLIOrchestrator.localNetworkHeldLocked(), "\(label): no held state on disk")
        let count = loads()
        sleep(3) // past the engine's retries and the 2 s grace period
        check(loads() == count, "\(label): nothing loads pf again afterwards")
    }

    static var guardFile: URL { root.appendingPathComponent("support/guard.json") }

    static func lastRelease() -> String { NetworkGuard.shared.lastRelease?.reason ?? "" }

    static func relaunches() -> Int {
        let text = (try? String(contentsOf: root.appendingPathComponent("relaunch.log"), encoding: .utf8)) ?? ""
        return text.split(separator: "\n").count
    }

    static func writeGuard(boot: String, token: String, connected: Bool) {
        let record = NetworkGuard.Record(
            bootSession: boot, token: token, holder: "own:3", connected: connected,
            inputs: .init(tunnelIf: "utun99", gatewayIps: ["198.51.100.7"], physicalIf: "en0",
                          allowNetworks: ["192.168.0.0/16"]))
        try? FileManager.default.createDirectory(at: guardFile.deletingLastPathComponent(),
                                                 withIntermediateDirectories: true)
        try! JSONEncoder().encode(record).write(to: guardFile)
    }

    /// guard.json as a version before §124 wrote it while Cisco's own
    /// client was connected: another holder name and two fields the gate
    /// no longer has.
    static func writeCiscoClientRecord(connected: Bool, token: String) {
        let old = """
        {"bootSession":"\(BootSession.id ?? "")","token":"\(token)","holder":"cisco","connected":\(connected),
         "inputs":{"tunnelIf":"utun99","gatewayIps":["198.51.100.7"],"physicalIf":"en0",
                   "allowNetworks":[],"allowDNS":true}}
        """
        try? FileManager.default.createDirectory(at: guardFile.deletingLastPathComponent(),
                                                 withIntermediateDirectories: true)
        try! Data(old.utf8).write(to: guardFile)
    }

    static func lastRules() -> String {
        let text = (try? String(contentsOf: root.appendingPathComponent("pf-rules.log"), encoding: .utf8)) ?? ""
        return text.components(separatedBy: "=== load").last ?? ""
    }

    static func assertProtection(_ session: HelperSession, _ phase: String, held: Bool, rules: Bool) {
        if phase != "connected" { // The App clears its hold flag when the tunnel connects.
            let networkHeld: Bool? = sync { session.getNetworkHeld(withReply: $0) }
            check(networkHeld == held, "\(phase): service hold reported as \(held)")
        }
        if phase == "reconnecting" {
            let ownHeld: Bool? = sync { session.getOwnProtectionHeld(withReply: $0) }
            check(ownHeld == true, "reconnecting: the App's own-connection hold query agrees")
        }
        let loaded = (try? String(contentsOf: root.appendingPathComponent("current.rules"), encoding: .utf8)) ?? ""
        check(loaded.contains("block drop out quick all") == rules, "\(phase): loaded protection rules")
        if phase == "connected" {
            check(loaded.contains("pass out quick on utun99 all"), "connected: policy permits the tunnel")
        }
    }

    static func prepareRelay(_ s: HelperSession, gateway: String) -> Bool {
        let pin = "pin-sha256:" + Data(repeating: 7, count: 32).base64EncodedString()
        let pem: String? = sync { reply in s.prepareRelay(gatewayIp: gateway, serverPin: pin, withReply: reply) }
        return !(pem ?? "").isEmpty
    }

    /// A record as a session of an earlier service run left it: an own
    /// engine's split set, holding gateway .7.
    static func writeOwnRecord(connected: Bool) {
        let record = NetworkGuard.Record(
            bootSession: BootSession.id ?? "", token: "10055", holder: "own:9", connected: connected,
            inputs: .init(tunnelIf: "utun99", gatewayIps: ["198.51.100.7"], physicalIf: "en0",
                          allowNetworks: ["192.168.1.0/24"],
                          localDNSServers: ["192.168.1.1"], directTable: true))
        try? FileManager.default.createDirectory(at: guardFile.deletingLastPathComponent(),
                                                 withIntermediateDirectories: true)
        try! JSONEncoder().encode(record).write(to: guardFile)
    }

    static func main() {
        let scenario = CommandLine.arguments.dropFirst().first ?? ""
        let session = HelperSession()
        NetworkGuard.shared.onGraceExpired = {
            session.releaseEverything(reason: NetworkGuard.Reason.appGone)
        }
        let app = "/Applications/AlwaysConnect-test.app"
        if !["restart-same-boot", "restart-other-boot", "legacy-pf-state", "direct-adopt", "old-record"]
            .contains(scenario) {
            session.harnessOwner(attached: true, appPath: app)
        }
        switch scenario {
        case "bounded-gateway-lookup":
            let server = "vpn.example.test"
            let peer = "198.51.100.7"
            let firewall = NetworkGuard.shared
            func open(_ budget: Int = 2500) -> (UInt64, Bool)? {
                let cutoff = DispatchTime.now() + .milliseconds(budget)
                return sync { reply in
                    session.requestProtectedLogin(server, candidate: "", rejected: false,
                                                  allowPreparation: true, deadline: cutoff.uptimeNanoseconds) {
                        ticket, ok, _, _ in reply((ticket, ok))
                    }
                }
            }
            func finish(_ ticket: UInt64, _ candidate: String) -> Bool? {
                sync { reply in session.finishProtectedLogin(ticket, candidate: candidate) { ok, _, _ in reply(ok) } }
            }
            // The fake pfctl reads the anchor from this private file.
            try! Data().write(to: root.appendingPathComponent("current.rules"))
            func expire() -> String? {
                sync { reply in
                    session.requestProtectedLogin(server, candidate: peer, rejected: false,
                                                  allowPreparation: true, deadline: DispatchTime.now().uptimeNanoseconds) {
                        _, _, _, notice in reply(notice)
                    }
                }
            }
            check(expire() == ProtectedLoginNotice.requestExpired && !firewall.isHoldingLocked
                  && !firewall.hasPendingLoginDeadlineLocked, "expired XPC leaves a direct network untouched")
            let ticket = open()?.0 ?? 0
            check(ticket != 0 && !firewall.isHoldingLocked && firewall.hasPendingLoginDeadlineLocked,
                  "empty cache grants a bounded lookup")
            check(finish(ticket, peer) == true && firewall.heldLocked?.inputs.gatewayIps == [peer],
                  "only a current result can open the verified carrier")
            check(expire() == ProtectedLoginNotice.requestExpired
                  && firewall.heldLocked?.inputs.gatewayIps == [peer], "expired XPC leaves the current hold untouched")
            check(disconnect(session) && !firewall.isHoldingLocked, "explicit release clears the session")
            let failed = open()?.0 ?? 0
            check(failed != 0 && finish(failed, "") == false && firewall.heldLocked?.inputs.gatewayIps.isEmpty == true,
                  "failed TLS leaves an empty-gateway hold")
            check(open()?.0 == 0 && firewall.isHoldingLocked, "an existing hold never grants a new lookup")
            check(disconnect(session), "released the failure hold")
            let started = DispatchTime.now()
            let abandoned = open()?.0 ?? 0
            let ruleFile = root.appendingPathComponent("current.rules")
            let installed = waitFor(3) {
                (try? String(contentsOf: ruleFile, encoding: .utf8))?.contains("block drop out quick all") == true
            }
            let elapsed = (DispatchTime.now().uptimeNanoseconds - started.uptimeNanoseconds) / 1_000_000
            check(installed && elapsed <= 3000, "stub received the blocking rule within three seconds (\(elapsed) ms)")
            check(abandoned != 0 && waitFor(3) { firewall.loginDeadlineStatus(abandoned) == .timedOutBlocked },
                  "the service blocks even if the App never returns a TLS result")
            check(finish(abandoned, peer) == false && firewall.heldLocked?.inputs.gatewayIps.isEmpty == true,
                  "late success cannot widen the timed-out hold")
            check(disconnect(session), "released the expired hold")
            let cancelled = open()?.0 ?? 0
            check(cancelled != 0 && disconnect(session) && finish(cancelled, peer) == false && !firewall.isHoldingLocked,
                  "manual release rejects the previous ticket")
            let disabled = open()?.0 ?? 0
            let off: Bool? = sync { session.setDropProtection(false, withReply: $0) }
            check(disabled != 0 && off == true && finish(disabled, peer) == false && !firewall.isHoldingLocked,
                  "turning off protection cancels an uninstalled deadline")
            try! Data("block drop out quick all\n".utf8).write(to: ruleFile)
            let unknown = open()
            check(unknown?.0 == 0 && unknown?.1 == false && firewall.isHoldingLocked,
                  "unaccounted anchor content refuses direct preparation")
            check(disconnect(session), "unconfirmed direct path released manually")
            let target = GatewayAddress(server)!
            let support = CLIOrchestrator.defaultSupportDir
            try! FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: support.path)
            check(LoginGatewayCache.rememberConnected(in: support, target: target, peer: peer), "fixture peer saved")
            let cached = open()
            check(cached?.0 == 0 && cached?.1 == true && firewall.isHoldingLocked && !firewall.hasPendingLoginDeadlineLocked,
                  "a cached connection applies protection immediately without a lookup window")
            check(disconnect(session), "cached session released")
            let file = support.appendingPathComponent("login-gateway-cache.json")
            try! FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: file.path)
            let unreadable: Int? = sync { session.getLoginGatewayReadiness(server, withReply: $0) }
            let refused = open()
            check(unreadable == -1 && refused?.0 == 0 && refused?.1 == false && firewall.isHoldingLocked,
                  "an unsafe cache reports unknown and never authorizes a direct lookup")
            check(disconnect(session), "unreadable cache hold released")
        case "cached-protected-login":
            let server = "vpn.example.test"
            let support = CLIOrchestrator.defaultSupportDir
            try! FileManager.default.createDirectory(at: support, withIntermediateDirectories: true)
            try! FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: support.path)
            let target = GatewayAddress(server)!
            func hasPeer(_ server: String) -> Bool? {
                sync { session.hasTrustedLoginGateway(server, withReply: $0) }
            }
            let before = pfLog()
            check(hasPeer(server) == false, "empty cache gives no ready indication")
            check(LoginGatewayCache.rememberConnected(in: support, target: target, peer: "2001:db8::7"),
                  "recorded a synthetic IPv6 peer")
            check(hasPeer(server) == false, "an IPv6 peer alone is not ready: the relay connects over IPv4")
            check(LoginGatewayCache.rememberConnected(in: support, target: target, peer: "198.51.100.7"),
                  "recorded a synthetic IPv4 peer")
            check(hasPeer(server) == true && hasPeer(server + ":8443") == false &&
                  hasPeer("other.example.test") == false, "readiness is bound to the selected host and port")
            check(pfLog() == before && status(session) == 0, "readiness neither writes firewall rules nor starts login")
            let peers: [String]? = sync { reply in
                session.beginProtectedLogin(server, candidate: "") { ok, addresses, reason in
                    if !ok { print("  login refused: \(reason)") }
                    reply(ok ? addresses : [])
                }
            }
            check(peers == ["198.51.100.7"] && NetworkGuard.shared.heldLocked?.inputs.gatewayIps == peers,
                  "immediate connection with no candidate installs the strict rule for the saved peer")
            check(connect(session) == true && waitFor(12) { status(session) == SessionDriverClient.State.connected.rawValue },
                  "cached peer reaches the mock tunnel through the normal login entry")
            check(disconnect(session), "manual disconnect replied")
        case "stale-gateway-cache-drops-dead-peer":
            // F-08: once a login through a cached gateway address ends without
            // reaching the gateway, that address must stop monopolising login so
            // the next manual connect prepares again and learns all verified peers.
            let server = "vpn.example.test"
            let deadPeer = "192.0.2.99"
            let support = CLIOrchestrator.defaultSupportDir
            try! FileManager.default.createDirectory(at: support, withIntermediateDirectories: true)
            try! FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: support.path)
            let target = GatewayAddress(server)!
            check(LoginGatewayCache.rememberConnected(in: support, target: target, peer: deadPeer),
                  "seeded dead cached gateway peer")
            func openProtected() -> (UInt64, Bool, [String], String)? {
                let deadline = DispatchTime.now().uptimeNanoseconds + 2_500_000_000
                return sync { reply in
                    session.requestProtectedLogin(server, candidate: "", rejected: false,
                                                  allowPreparation: true, deadline: deadline) {
                        reply(($0, $1, $2, $3))
                    }
                }
            }
            setenv("FAKE_PRECONNECT", "refused", 1)
            let first = openProtected()
            check(first?.0 == 0 && first?.1 == true && first?.2 == [deadPeer],
                  "first login starts from the cached peer")
            check(connect(session) == true, "engine starts with the dead cached peer")
            check(waitFor(8) {
                let st = status(session)
                return st == SessionDriverClient.State.authenticating.rawValue
                    || st == SessionDriverClient.State.connecting.rawValue
            }, "engine attempted login through the dead cached peer")
            usleep(400_000)
            check(disconnect(session), "manual disconnect after unreachable login")
            check(waitFor(10) { status(session) == SessionDriverClient.State.disconnected.rawValue && !NetworkGuard.shared.isHoldingLocked && session.isIdle },
                  "network released after unreachable cached login")
            check(LoginGatewayCache.lookup(in: support, target: target).isEmpty,
                  "unreachable cached peer is dropped after login fails to reach gateway")
            let second = openProtected()
            check((second?.0 ?? 0) != 0,
                  "next manual connect receives a preparation ticket instead of reusing the dead peer")
            unsetenv("FAKE_PRECONNECT")
            let finished: (Bool, [String], String)? = sync { reply in
                session.finishProtectedLogin(second!.0, candidate: "198.51.100.7,198.51.100.11") {
                    reply(($0, $1, $2))
                }
            }
            check(finished?.0 == true && finished?.1 == ["198.51.100.7", "198.51.100.11"],
                  "preparation accepts all verified addresses for the gateway name")
            check(connect(session) == true && waitFor(12) { status(session) == SessionDriverClient.State.connected.rawValue },
                  "re-prepared login establishes tunnel")
            let saved = LoginGatewayCache.lookup(in: support, target: target)
            check(saved.contains("198.51.100.7") && saved.contains("198.51.100.11") && !saved.contains(deadPeer),
                  "established session saves all verified peers and keeps dead peer out (\(saved))")
            check(disconnect(session), "final disconnect replied")
        case "credential-update-while-connected":
            // F-09: saving a new password or Group while connected hands over
            // the running engine without dropping protection or forcing phone
            // approval when the login identity (server/group/user) is unchanged.
            let signalLog = root.appendingPathComponent("signals.log")
            let credLog = root.appendingPathComponent("creds.log")
            let rejectCookie = root.appendingPathComponent("reject-cookie")
            setenv("FAKE_SIGNAL_LOG", signalLog.path, 1)
            setenv("FAKE_CREDENTIAL_LOG", credLog.path, 1)
            setenv("FAKE_REJECT_COOKIE_FILE", rejectCookie.path, 1)
            setenv("FAKE_UP_SECONDS", "4", 1)
            let server = "vpn.example.test"
            let support = CLIOrchestrator.defaultSupportDir
            try! FileManager.default.createDirectory(at: support, withIntermediateDirectories: true)
            try! FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: support.path)
            check(sync { session.setDropProtection(false, withReply: $0) } == true, "start unprotected")
            check(connect(session) == true && waitFor(12) { status(session) == SessionDriverClient.State.connected.rawValue },
                  "initial session connected")
            // Enable drop protection after connecting (no preparedLogin cached yet)
            // so a credential save must reuse the verified active gateway instead of failing closed.
            check(sync { session.setDropProtection(true, withReply: $0) } == true, "drop protection enabled while connected")
            let signalsBeforeNoOp = (try? String(contentsOf: signalLog, encoding: .utf8)) ?? ""
            let unchanged: Bool? = sync { reply in
                session.connect(server: server, group: "", username: "u", password: "p", withReply: reply)
            }
            usleep(200_000)
            let signalsAfterNoOp = (try? String(contentsOf: signalLog, encoding: .utf8)) ?? ""
            check(unchanged == true && signalsAfterNoOp == signalsBeforeNoOp,
                  "re-saving identical credentials does not restart or signal the running engine")
            let savedPass: Bool? = sync { reply in
                session.connect(server: server, group: "", username: "u", password: "new-password", withReply: reply)
            }
            check(savedPass == true, "saving a new password while connected is accepted without losing protection")
            check(waitFor(10) {
                ((try? String(contentsOf: signalLog, encoding: .utf8)) ?? "").contains("HUP")
            }, "password change keeps session with SIGHUP (no phone approval needed)")
            check(waitFor(12) { status(session) == SessionDriverClient.State.connected.rawValue },
                  "session stays connected after password save")
            // Simulate the session cookie expiring later: the running engine must re-login with the new password.
            try! Data("1\n".utf8).write(to: rejectCookie)
            check(waitFor(15) {
                let lines = ((try? String(contentsOf: credLog, encoding: .utf8)) ?? "").split(separator: "\n")
                return lines.contains { $0 == "0||new-password" }
            }, "after cookie expiry, engine logs in with the newly saved password")
            try? FileManager.default.removeItem(at: rejectCookie)
            check(waitFor(12) { status(session) == SessionDriverClient.State.connected.rawValue },
                  "re-authenticated session connected with new password")
            let savedGroup: Bool? = sync { reply in
                session.connect(server: server, group: "staff", username: "u", password: "new-password", withReply: reply)
            }
            check(savedGroup == true, "saving a new Group while connected is accepted")
            check(waitFor(12) {
                let lines = ((try? String(contentsOf: credLog, encoding: .utf8)) ?? "").split(separator: "\n")
                return lines.contains { $0 == "0|staff|new-password" }
            }, "Group change reconnects with the updated authgroup")
            check(waitFor(12) { status(session) == SessionDriverClient.State.connected.rawValue },
                  "session connected on new Group")
            check(disconnect(session), "disconnect replied")
            assertReleased("credential-update-while-connected")
        case "own-split-rules-keep-allowlist":
            // New split rules while a protected own connection is up (a
            // site-list update) must leave the tunnel set's allowlist alone:
            // the login list once replaced it and blocked the proxy server
            // (DESIGN §115, spec/vm-tests/cases.toml OWN-07; real Mac 2026-12-17).
            let server = "vpn.example.test"
            let support = CLIOrchestrator.defaultSupportDir
            try! FileManager.default.createDirectory(at: support, withIntermediateDirectories: true)
            try! FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: support.path)
            check(LoginGatewayCache.rememberConnected(in: support, target: GatewayAddress(server)!, peer: "198.51.100.7"),
                  "recorded a synthetic IPv4 peer")
            let rules = "full:direct.example\ndirectnet:203.0.113.0/24"
            check(sync { session.setDirectRuleText(rules, withReply: $0) } == true, "split rules before login")
            let proxy = "198.51.100.9/32", written = "192.168.0.0/16"
            check(sync { session.updateAllowNetworks([proxy, written], withReply: $0) } == true, "allowlist pushed")
            let peers: [String]? = sync { reply in
                session.beginProtectedLogin(server, candidate: "") { ok, addresses, reason in
                    if !ok { print("  login refused: \(reason)") }
                    reply(ok ? addresses : [])
                }
            }
            check(peers == ["198.51.100.7"], "protected login with the saved peer")
            check(connect(session) == true && waitFor(12) { status(session) == SessionDriverClient.State.connected.rawValue },
                  "own tunnel up")
            let tunnelSet = { () -> Bool in
                let held = NetworkGuard.shared.heldLocked?.inputs
                return held?.tunnelIf.isEmpty == false && held?.loginPort != nil
            }
            check(waitFor(10) { tunnelSet() && lastRules().contains("to \(proxy) no state") },
                  "tunnel set keeps the login port and passes the proxy server (\(NetworkGuard.shared.heldLocked?.inputs.allowNetworks ?? []))")
            let before = lastRules()
            check(sync { session.setDirectRuleText(rules + "\nfull:new.example", withReply: $0) } == true,
                  "new split rules while connected")
            _ = waitFor(2) { lastRules() != before }
            let after = NetworkGuard.shared.heldLocked?.inputs.allowNetworks ?? []
            check(after.contains(proxy) && after.contains(written) && lastRules().contains("to \(proxy) no state")
                  && lastRules().contains("to \(written) no state"),
                  "proxy server and written network still pass after new split rules (\(after))")
            check(disconnect(session), "manual disconnect replied")
            _ = waitFor(15) { (sync { reply in session.getSessionInfo { reason, _ in reply(reason) } } ?? 0) == 1 }
            assertReleased("own-split-rules-keep-allowlist")
        case "cold-protected-login":
            let server = "https://198.51.100.7:8443"
            func prepare(_ candidate: String) -> Bool? {
                sync { reply in session.beginProtectedLogin(server, candidate: candidate) { ok, _, _ in reply(ok) } }
            }
            check(prepare("") == false, "a numeric target alone never authorizes a carrier")
            let held = NetworkGuard.shared.heldLocked?.inputs
            check(held?.loginPort == 8443 && held?.gatewayIps.isEmpty == true, "empty-address policy stays installed (port \(held?.loginPort ?? 0), addresses \(held?.gatewayIps.count ?? -1))")
            check(connect(session) == false, "failed preparation cannot be followed by an unprotected login")
            check(prepare("198.51.100.7") == true, "a previously verified candidate may be used")
            check(disconnect(session) && !NetworkGuard.shared.isHoldingLocked, "manual disconnect releases the pre-login hold")
        case "egress-drop-dependency":
            let group = EgressProtection.Group(id: 1, name: "Fixture", enabled: true,
                sites: ["site.example"], expect: ["ZZ"])
            let config = EgressProtection(enabled: true, groups: [group])
            let json = String(decoding: try! JSONEncoder().encode(config), as: UTF8.self)
            func apply() -> Bool? { sync { reply in session.setEgressProtection(json, withReply: reply) } }
            func setDrop(_ on: Bool) -> Bool? { sync { reply in session.setDropProtection(on, withReply: reply) } }
            check(apply() == true, "group accepted with drop protection enabled")
            check(setDrop(false) == true, "service accepts switch-off")
            check(apply() == false, "egress cannot be enabled without drop protection")
            check(setDrop(true) == true && apply() == true, "group accepted after restoring drop protection")
        case "egress-on-while-connected":
            // §125.11: switching exit protection on starts the same login
            // over. Until the new tunnel is up nothing enforces the rules, so
            // "saved" must not come while the state still says connected.
            // The stand-in has no gate for that tunnel: it ends there.
            let group = EgressProtection.Group(id: 1, name: "Fixture", enabled: true,
                sites: ["site.example"], expect: ["ZZ"])
            check(prepareRelay(session, gateway: "198.51.100.7"), "relay prepared")
            check(connect(session) == true && waitFor(10) { status(session) == 4 }, "own tunnel up")
            let json = String(decoding: try! JSONEncoder().encode(EgressProtection(enabled: true, groups: [group])), as: UTF8.self)
            check(sync { reply in session.setEgressProtection(json, withReply: reply) } == true, "exit protection saved")
            check(status(session) == 1, "the login starts over before the save is confirmed")
            check(disconnect(session), "disconnect replied")
        case "egress-after-late-protection":
            // §133.3: drop protection came on after the login, so there is no
            // prepared gateway address left. Exit protection must still start
            // the login over, with and without a certificate relay, instead of
            // leaving a closed network that nobody reconnects.
            let server = "vpn.example.test"
            let support = CLIOrchestrator.defaultSupportDir
            try! FileManager.default.createDirectory(at: support, withIntermediateDirectories: true)
            try! FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: support.path)
            check(LoginGatewayCache.rememberConnected(in: support, target: GatewayAddress(server)!, peer: "198.51.100.7"),
                  "the gateway was remembered when a tunnel came up")
            let group = EgressProtection.Group(id: 1, name: "Late", enabled: true, sites: ["site.example"], expect: ["ZZ"])
            func save(_ on: Bool) -> Bool? {
                let json = String(decoding: try! JSONEncoder().encode(EgressProtection(enabled: on, groups: [group])), as: UTF8.self)
                return sync { reply in session.setEgressProtection(json, withReply: reply) }
            }
            for login in ["certificate", "direct"] {
                let ready: Bool? = sync { reply in session.beginProtectedLogin(server, candidate: "") { ok, _, _ in reply(ok) } }
                check(ready == true, "\(login): login prepared")
                if login == "certificate" { check(prepareRelay(session, gateway: "198.51.100.7"), "relay prepared") }
                check(connect(session) == true && waitFor(12) { status(session) == 4 }, "\(login): tunnel up")
                for on in [false, true] {
                    check(sync { reply in session.setDropProtection(on, withReply: reply) } == true, "\(login): drop protection \(on)")
                }
                check(save(true) == true, "\(login): exit protection saved")
                // The stand-in has no gate: the new login ends on that.
                check(waitFor(12) { (sync { reply in session.getSessionInfo { reason, _ in reply(reason) } } ?? 0) == 4 },
                      "\(login): the login started over through the gate")
                check(save(false) == true && disconnect(session), "\(login): disconnect replied")
            }
        case "direct-login-split-and-egress":
            // Own connection with clientCertificate = "none" (no certificate
            // relay): split DNS, split proxy and exit protection must work the
            // same as a relayed login.
            let cleared: String? = sync { reply in session.prepareRelay(gatewayIp: "", serverPin: "", withReply: reply) }
            check(cleared == "", "certificate relay explicitly cleared for direct login")
            let rules = "full:direct.example\nproxy:0 socks5 127.0.0.1 1080\nvia:0:proxy.example"
            check(sync { session.setDirectRuleText(rules, withReply: $0) } == true, "split direct + proxy rules stored")
            check(connect(session) == true && waitFor(10) { status(session) == 4 }, "direct own tunnel up")
            let splitJSON = { () -> String in sync { reply in session.getSplitStatus(withReply: reply) } ?? "" }
            check(waitFor(5) {
                let s = splitJSON()
                return s.contains("\"splitRunning\":true") && s.contains("\"proxyBytes\":{") && s.contains("\"proxyHealth\":[")
            }, "split DNS forwarder and split proxy run without a certificate relay (\(splitJSON()))")
            check(lastRules().contains("table <ac_direct> persist")
                  && lastRules().contains("pass out quick to <ac_direct> no state"),
                  "direct table is armed in pf without a certificate relay")
            let group = EgressProtection.Group(id: 1, name: "DirectEgress", enabled: true,
                sites: ["site.example"], expect: ["ZZ"])
            let json = String(decoding: try! JSONEncoder().encode(EgressProtection(enabled: true, groups: [group])), as: UTF8.self)
            check(sync { reply in session.setEgressProtection(json, withReply: reply) } == true, "exit protection saved on direct login")
            check(status(session) == 1, "direct login restarts to engage exit protection gate")
            // The stand-in has no gate. Ending on the missing component shows
            // that the new login was started through one.
            let reason = { () -> Int in sync { reply in session.getSessionInfo { reason, _ in reply(reason) } } ?? 0 }
            check(waitFor(15) { reason() == 4 }, "the new login goes through the exit protection gate")
            check(disconnect(session), "disconnect replied")
            check(waitFor(15) { reason() == 1 }, "the manual disconnect is the final reason")
            assertReleased("direct-login-split-and-egress")
        case "proxy-only-egress-lifecycle":
            // §71: proxy-only session carries exit protection while Cisco is off,
            // disables it when drop protection turns off, and stops immediately
            // when the App sends setProxyOnly(false) (quit / reset network).
            let group = EgressProtection.Group(id: 1, name: "ProxyEgress", enabled: true,
                sites: ["site.example"], expect: ["ZZ"])
            let config = EgressProtection(enabled: true, groups: [group])
            let json = String(decoding: try! JSONEncoder().encode(config), as: UTF8.self)
            func applyEgress() -> Bool? { sync { reply in session.setEgressProtection(json, withReply: reply) } }
            func setProxyOnly(_ on: Bool) -> Bool? {
                sync { reply in session.setProxyOnly(on) { running, _ in reply(running) } }
            }
            func egressStatus() -> String { sync { reply in session.getEgressStatus(withReply: reply) } ?? "" }
            func setDrop(_ on: Bool) -> Bool? { sync { reply in session.setDropProtection(on, withReply: reply) } }
            check(applyEgress() == true, "egress config accepted before starting proxy-only")
            check(setProxyOnly(true) == true, "proxy-only starts with zero proxies when egress is active")
            let s1 = egressStatus()
            check(s1.contains("\"running\":true"),
                  "proxy-only reports running egress status (\(s1))")
            check(setDrop(false) == true, "turning drop protection off succeeds")
            check(egressStatus() == "{}", "disabling drop protection clears proxy-only egress controller")
            check(setDrop(true) == true && applyEgress() == true, "re-enabling drop protection and egress works")
            check(egressStatus().contains("\"running\":true"), "proxy-only egress resumes after re-enabling")
            check(setProxyOnly(false) == false, "setProxyOnly(false) stops proxy-only immediately even with egress active")
            check(egressStatus() == "{}", "stopped proxy-only reports empty egress status")
        case "proxy-only-warning-lifecycle":
            // R4-B3: active PF hold now reports "网络已拦截，只开代理已暂停"
            // instead of misreporting unconfirmed local network recovery.
            let warning = "网络已拦截，只开代理已暂停"
            func proxyOnly(_ on: Bool) -> (Bool, String)? {
                sync { reply in session.setProxyOnly(on) { running, error in reply((running, error)) } }
            }
            func adoptHold() {
                writeOwnRecord(connected: false)
                NetworkGuard.shared.adoptAtStart()
                check(CLIOrchestrator.localNetworkHeldLocked(), "restored hold is present")
            }
            func checkBlocked() {
                let result = proxyOnly(true)
                check(result?.0 == false && result?.1 == warning, "current startup failure is reported")
            }
            func checkInactive() {
                let result = proxyOnly(false)
                check(result?.0 == false && result?.1 == "", "disabled proxy-only retires its failure")
            }

            adoptHold()
            checkBlocked()
            checkInactive()
            checkBlocked()
            check(disconnect(session), "releasing the hold restores local networking")
            let recovered = proxyOnly(true)
            check(recovered?.0 == true && recovered?.1 == "", "standalone recovery clears the startup warning")
            checkInactive()

            adoptHold()
            checkBlocked()
            check(connect(session) == true, "own connection accepted")
            check(waitFor(10) { status(session) == SessionDriverClient.State.connected.rawValue },
                  "own connection takes over")
            let takenOver = proxyOnly(true)
            check(takenOver?.0 == false && takenOver?.1 == "", "own connection retires the standalone startup warning")
            checkInactive()
            check(disconnect(session), "own connection disconnect acknowledged")
        case "own-disconnect-proxy-handover":
            let signalLog = root.appendingPathComponent("signals")
            setenv("FAKE_SIGNAL_LOG", signalLog.path, 1)
            setenv("FAKE_STOP_DELAY", "2", 1)
            let connected = SessionDriverClient.State.connected.rawValue
            let disconnected = SessionDriverClient.State.disconnected.rawValue
            func proxyRunning() -> Bool {
                let text: String? = sync { reply in session.getSplitStatus(withReply: reply) }
                return text?.contains("\"proxyOnly\":true") == true
            }
            let started: Bool? = sync { reply in
                session.setProxyOnly(true) { running, _ in reply(running) }
            }
            check(started == true, "proxy-only runs before connecting")
            check(connect(session) == true, "own connection accepted")
            check(waitFor(10) { status(session) == connected }, "own connection takes over split DNS")
            check(!proxyRunning(), "proxy-only handed its resources to the connection")
            check(disconnect(session), "disconnect acknowledged")
            check(waitFor(1) { FileManager.default.fileExists(atPath: signalLog.path) }, "child is still finishing logout")
            check(status(session) == disconnected && statusDetail(session) == "正在断开…",
                  "transitional disconnecting state is published while logout is running (R2-9C)")
            check(!proxyRunning(), "proxy-only waits until logout finishes")
            check(waitFor(12) { status(session) == disconnected && statusDetail(session) == "" },
                  "clean disconnected state is published after cleanup")
            check(!CLIOrchestrator.localNetworkHeldLocked(), "the first disconnected state has no hold")
            check(proxyRunning(), "the first disconnected state sees proxy-only ready")
            let detail: String? = sync { reply in session.getStatus { _, detail in reply(detail) } }
            check(detail == "", "normal disconnect carries no error detail")
            let proxyLedger = CLIOrchestrator.defaultSupportDir.appendingPathComponent("proxy-routes")
            try! "boot \(BootSession.id ?? "")\n198.19.128.0/17 127.0.0.1\n"
                .write(to: proxyLedger, atomically: true, encoding: .utf8)
            check(disconnect(session), "repeated disconnect acknowledged")
            check(proxyRunning() && FileManager.default.fileExists(atPath: proxyLedger.path),
                  "a repeated disconnect leaves the active proxy-only session and its route alone")
        case "own-disconnect":
            check(connect(session) == true, "own connection accepted")
            check(waitFor(10) { loads() >= 1 }, "own tunnel up, pf loaded")
            check(disconnect(session), "disconnect replied")
            _ = waitFor(15) {
                (sync { reply in session.getSessionInfo { reason, _ in reply(reason) } } ?? 0) == 1
            }
            assertReleased("own-disconnect")
        case "held-login-network-update":
            let firewall = NetworkGuard.shared
            let initial: Bool? = sync { session.setDirectRuleText("directnet:198.51.100.0/24", withReply: $0) }
            check(initial == true, "direct rules received before login")
            let accepted: Bool? = sync { reply in
                session.beginProtectedLogin("vpn.example.test", candidate: "") { ok, _, _ in reply(ok) }
            }
            check(accepted == false && firewall.isHoldingLocked, "missing trusted peer leaves a held login")
            assertProtection(session, "protected_login", held: true, rules: true)
            check(lastRules().contains("to 198.51.100.0/24 no state"), "first hold includes the saved direct network")
            let holder = firewall.heldLocked?.holder
            let changed: Bool? = sync { session.setDirectDomains(["directnet:203.0.113.0/24", "except:ipcidr:203.0.113.128/25"], withReply: $0) }
            check(changed == true && lastRules().contains("to 203.0.113.0/25 no state")
                  && !lastRules().contains("198.51.100.0/24"), "legacy rules call updates the active anchor immediately")
            let cleared: Bool? = sync { session.setDirectRuleText("", withReply: $0) }
            check(cleared == true && !lastRules().contains("203.0.113.")
                  && firewall.heldLocked?.holder == holder, "turning direct split off removes its network and keeps the login hold")
            check(disconnect(session), "disconnect replied")
            assertReleased("held-login-network-update")
        case "preconnect-stop", "preconnect-error":
            let blocked = scenario == "preconnect-stop"
            setenv("FAKE_PRECONNECT", blocked ? "blocked" : "refused", 1)
            check(sync { session.setDropProtection(false, withReply: $0) } == true, "drop protection off")
            check(connect(session) == true, "own connection accepted")
            let marker = root.appendingPathComponent("preconnect.pid")
            if blocked {
                check(waitFor(5) { FileManager.default.fileExists(atPath: marker.path) }, "child ignores TERM before the connect hook")
            } else {
                check(waitFor(5) {
                    sync { reply in session.getStatus { _, detail in reply(detail) } } == "VPN 网关拒绝连接"
                }, "first failed attempt publishes a fixed error without its endpoint")
            }
            check(disconnect(session), "disconnect replied")
            check(waitFor(4) {
                status(session) == 0
                    && sync { reply in session.getSessionInfo { reason, _ in reply(reason) } } == 1
                    && !NetworkGuard.shared.isHoldingLocked
            }, "manual stop reaches disconnected and direct within four seconds")
            if let text = try? String(contentsOf: marker, encoding: .utf8),
               let pid = Int32(text.trimmingCharacters(in: .whitespacesAndNewlines)) {
                check(kill(pid, 0) == -1 && errno == ESRCH, "no pre-connect child remains")
            }
        case "own-lan-direct":
            // §40.1: without the domain split's forwarder (no relay here),
            // the gateway's private excludes still go via the physical
            // router, and the route is undone on disconnect.
            setenv("FAKE_CONNECT_HOOK",
                   "connect tun=utun99 gateway=198.51.100.7 lanex=172.31.240.0/20 phys=en0 physgw=192.0.2.1", 1)
            defer { unsetenv("FAKE_CONNECT_HOOK") }
            let journal = TestSeam.supportDir!.appendingPathComponent("route-ledger")
            let journalled = { ((try? String(contentsOf: journal, encoding: .utf8)) ?? "").split(separator: "\n") }
            check(connect(session) == true, "own connection accepted")
            check(waitFor(10) {
                journalled().contains { line in
                    let cols = line.split(separator: " ")
                    return cols.count >= 2 && cols[0] == "172.31.240.0/20" && cols[1] == "192.0.2.1"
                }
            },
                  "the gateway's private exclude routed via the physical router (\(journalled()))")
            check(waitFor(5) { lastRules().contains("172.31.240.0/20") }, "and let through pf")
            check(disconnect(session), "disconnect replied")
            _ = waitFor(15) {
                (sync { reply in session.getSessionInfo { reason, _ in reply(reason) } } ?? 0) == 1
            }
            check(!FileManager.default.fileExists(atPath: journal.path), "the route undone on disconnect")
            assertReleased("own-lan-direct")
        case "update-after-disconnect":
            // §80.4: the App updates the service right after a disconnect, so
            // launchd's SIGTERM comes while openconnect still signs off. The
            // service has to take its routes back first; ended before that it
            // left hundreds that only a reboot removed.
            setenv("FAKE_STOP_DELAY", "2", 1)
            setenv("FAKE_CONNECT_HOOK",
                   "connect tun=utun99 gateway=198.51.100.7 lanex=172.31.240.0/20 phys=en0 physgw=192.0.2.1", 1)
            defer { unsetenv("FAKE_STOP_DELAY"); unsetenv("FAKE_CONNECT_HOOK") }
            let ledger = TestSeam.supportDir!.appendingPathComponent("route-ledger")
            let rows = { (try? String(contentsOf: ledger, encoding: .utf8)) ?? "" }
            check(connect(session) == true, "own connection accepted")
            check(waitFor(10) { rows().contains("172.31.240.0/20 192.0.2.1") }, "the session owns a route")
            check(disconnect(session), "disconnect replied")
            check(rows().contains("172.31.240.0/20 192.0.2.1"), "openconnect is still signing off")
            session.shutdown()
            check(!FileManager.default.fileExists(atPath: ledger.path), "its route is undone before the service ends")
        case "sigterm-releases-network":
            // F-31 (DESIGN §140.1): SIGTERM without a fresh service-update.pending
            // marker (e.g. Login Items disabled) releases pf and routes like a quit
            // instead of leaving the Mac blocked with no service to recover.
            check(connect(session) == true, "own connection accepted")
            check(waitFor(10) { status(session) == 4 }, "own tunnel up")
            session.shutdown(releaseNetwork: true)
            assertReleased("sigterm-releases-network")
            check(!CLIOrchestrator.localNetworkHeldLocked(), "sigterm-releases-network: no held state on disk")
        case "sigterm-update-keeps-hold":
            // F-31 (DESIGN §140.1): SIGTERM during our own service update keeps the
            // network held for the replacement service to adopt.
            check(connect(session) == true, "own connection accepted")
            check(waitFor(10) { status(session) == 4 }, "own tunnel up")
            // Drop into blocking hold, then simulate update shutdown.
            setenv("FAKE_UP_SECONDS", "600", 1)
            session.shutdown(releaseNetwork: false)
            check(NetworkGuard.shared.isHoldingLocked, "sigterm-update-keeps-hold: pf stays held across update")
            // Clean up for harness exit.
            NetworkGuard.shared.release(holder: nil, reason: NetworkGuard.Reason.user)
        case "own-protection-off":
            // 断线保护关 (DESIGN.md §26.19): the own connection loads no pf
            // set, and a drop (the stand-in exits after 2 s up) leaves
            // nothing held while the engine reconnects.
            setenv("FAKE_UP_SECONDS", "4", 1)
            check(sync { reply in session.setDropProtection(false, withReply: reply) } == true,
                  "drop protection set off")
            check(connect(session) == true, "own connection accepted")
            check(waitFor(10) { status(session) == 4 }, "own tunnel up")
            var sawDrop = false
            check(waitFor(20) {
                let state = status(session)
                if state == 5 { sawDrop = true }
                return sawDrop && state == 4
            }, "dropped and reconnected")
            check(loads() == 0, "no pf set loaded, connected or dropped (\(loads()) loads)")
            check(!NetworkGuard.shared.isHoldingLocked, "nothing held")
            check(disconnect(session), "disconnect replied")
            _ = waitFor(15) {
                (sync { reply in session.getSessionInfo { reason, _ in reply(reason) } } ?? 0) == 1
            }
            check(!CLIOrchestrator.localNetworkHeldLocked(), "own-protection-off: no held state on disk")
        case "own-reconnect-cause":
            // A tunnel that reconnects inside openconnect leaves openconnect's
            // own reason in the service log, once per minute (DESIGN §114,
            // spec/vm-tests/cases.toml OWN-06; seen on a real Mac 2026-12-14
            // with nothing saying why).
            let cause = "CSTP Dead Peer Detection detected dead peer!"
            setenv("FAKE_UP_SECONDS", "4", 1)
            setenv("FAKE_INTERNAL_RECONNECT", "1", 1)
            setenv("FAKE_RECONNECT_CAUSE", cause, 1)
            check(connect(session) == true, "own connection accepted")
            check(waitFor(10) { status(session) == 4 }, "own tunnel up")
            var sawDrop = false
            check(waitFor(20) {
                let state = status(session)
                if state == 5 { sawDrop = true }
                return sawDrop && state == 4
            }, "reconnected inside openconnect")
            let logged = {
                ((try? String(contentsOf: root.appendingPathComponent("stderr.log"), encoding: .utf8)) ?? "")
                    .components(separatedBy: "\n").filter { $0.contains("[engine] openconnect: \(cause)") }.count
            }
            check(waitFor(5) { logged() >= 1 }, "the service log keeps openconnect's reason")
            check(logged() == 1, "said twice, logged once (\(logged()))")
            check(disconnect(session), "disconnect replied")
            _ = waitFor(15) {
                (sync { reply in session.getSessionInfo { reason, _ in reply(reason) } } ?? 0) == 1
            }
            assertReleased("own-reconnect-cause")
        case "own-protection-toggle":
            // The switch flipped in a running own connection: off lets go
            // of the set at once, on loads it again (§26.19).
            check(connect(session) == true, "own connection accepted")
            check(waitFor(10) { loads() >= 1 && NetworkGuard.shared.isHoldingLocked }, "own tunnel up, pf loaded")
            check(sync { reply in session.setDropProtection(false, withReply: reply) } == true,
                  "drop protection set off")
            check(waitFor(5) { !NetworkGuard.shared.isHoldingLocked }, "set released when switched off")
            let before = loads()
            check(sync { reply in session.setDropProtection(true, withReply: reply) } == true,
                  "drop protection set on")
            check(waitFor(5) { loads() > before && NetworkGuard.shared.isHoldingLocked }, "set loaded again when switched on")
            check(disconnect(session), "disconnect replied")
            _ = waitFor(15) {
                (sync { reply in session.getSessionInfo { reason, _ in reply(reason) } } ?? 0) == 1
            }
            assertReleased("own-protection-toggle")
        case "grace-expiry":
            // App crashed while holding: relaunch tried, hold ends after
            // the grace period, reason kept for the App.
            check(arm(), "login hold armed")
            session.harnessOwner(attached: false)
            check(relaunches() == 1, "App relaunch attempted once")
            check(NetworkGuard.shared.isHoldingLocked, "still holding within the grace period")
            check(waitFor(5) { !NetworkGuard.shared.isHoldingLocked }, "released after the grace period")
            check(lastRelease() == NetworkGuard.Reason.appGone, "release reason recorded: app-gone (\(lastRelease()))")
            assertReleased("grace-expiry")
        case "grace-cancelled":
            check(arm(), "login hold armed")
            session.harnessOwner(attached: false)
            usleep(500_000)
            session.harnessOwner(attached: true, appPath: app)
            sleep(3)
            check(NetworkGuard.shared.isHoldingLocked, "App back within the grace period: still holding")
            check(lastRelease().isEmpty, "no release recorded")
            check(disconnect(session), "disconnect replied")
            assertReleased("grace-cancelled")
        case "quit-no-relaunch":
            // A quit releases first: the App leaving is not a crash.
            check(arm(), "login hold armed")
            check(disconnect(session), "quit's disconnect replied")
            session.harnessOwner(attached: false)
            check(relaunches() == 0, "no relaunch after a quit")
            assertReleased("quit-no-relaunch")
        case "restart-same-boot":
            // A service restart in this boot: adopt, block, give back the
            // adopted pf reference when the grace period ends.
            writeGuard(boot: BootSession.id ?? "", token: "10042", connected: true)
            NetworkGuard.shared.adoptAtStart()
            check(NetworkGuard.shared.isHoldingLocked, "adopted the hold")
            check(loads() == 1, "blocking set loaded in place of the connected set")
            check(waitFor(5) { !NetworkGuard.shared.isHoldingLocked }, "released after the grace period with no App")
            check(pfLog().contains("-X 10042"), "adopted pf reference given back")
            check(lastRelease() == NetworkGuard.Reason.appGone, "release reason: app-gone")
            assertReleased("restart-same-boot", adoptedReferences: 1)
        case "restart-other-boot":
            writeGuard(boot: "00000000-0000-0000-0000-000000000000", token: "10042", connected: false)
            NetworkGuard.shared.adoptAtStart()
            check(!NetworkGuard.shared.isHoldingLocked, "record from another boot not adopted")
            check(loads() == 0, "nothing loaded at boot")
            check(!FileManager.default.fileExists(atPath: guardFile.path), "record removed")
            check(lastRelease() == NetworkGuard.Reason.reboot, "release reason: reboot")
        case "legacy-pf-state":
            let legacy = root.appendingPathComponent("support/pf-state.json")
            try? FileManager.default.createDirectory(at: legacy.deletingLastPathComponent(),
                                                     withIntermediateDirectories: true)
            try! Data("{}".utf8).write(to: legacy)
            NetworkGuard.shared.adoptAtStart()
            check(!FileManager.default.fileExists(atPath: legacy.path), "older build's pf-state removed")
            check(!NetworkGuard.shared.isHoldingLocked && loads() == 0, "nothing held or loaded")
        case "own-replace", "own-replace-mid-load":
            // F4 (§30.1, §143): a replaced engine must not release its successor's set,
            // even when replacement arrives mid-pfctl-load before snapshot.record is published.
            check(connect(session) == true, "first own connection accepted")
            check(waitFor(10) { loads() >= 1 }, "first tunnel up")
            let r: Bool? = sync { reply in
                session.connect(server: "vpn2.example.test", group: "", username: "u", password: "p",
                                withReply: reply)
            }
            check(r == true, "second connection replaces the first")
            check(waitFor(10) { loads() >= 2 }, "second tunnel up")
            sleep(3)
            check(NetworkGuard.shared.isHoldingLocked, "still holding after the old engine wound down")
            let duringHandover = pfLog()
            let earlyFlushes = duringHandover.filter { $0.contains("-F rules") || $0.hasPrefix("-X ") }
            let handoverEnables = duringHandover.filter { $0 == "-E" }.count
            check(earlyFlushes.isEmpty, "no unprotected flush or release during handover (\(earlyFlushes))")
            check(handoverEnables == 1, "single pf enable reference kept across handover (\(handoverEnables) -E)")
            // The handover makes the first engine stale before the second
            // exists (§30.1, §143), so the newest holder is own:3, not own:2.
            check(NetworkGuard.shared.holderLocked == "own:3", "the new engine holds (\(NetworkGuard.shared.holderLocked ?? "-"))")
            check(disconnect(session), "disconnect replied")
            _ = waitFor(15) {
                (sync { reply in session.getSessionInfo { reason, _ in reply(reason) } } ?? 0) == 1
            }
            assertReleased(scenario)
        case "orphan-sweep":
            // F6: a crashed run's openconnect / routing core is ended at start.
            // One process each (no child that could outlive it and hold
            // the output pipe): perl scripts named like the real tools,
            // carrying the real arguments.
            func standIn(_ name: String, _ args: [String]) -> Process {
                let path = root.appendingPathComponent(name).path
                try? "#!/usr/bin/perl\nsleep 600;\n".write(toFile: path, atomically: true, encoding: .utf8)
                chmod(path, 0o755)
                let p = Process()
                p.executableURL = URL(fileURLWithPath: path)
                p.arguments = args
                p.standardOutput = FileHandle.nullDevice
                p.standardError = FileHandle.nullDevice
                try! p.run()
                return p
            }
            let markers = HelperDaemon.leftoverMarkers
            let oc = standIn("openconnect", ["--server=x", markers[0].1])
            let tail = standIn("tail", ["-f", markers[0].1])
            usleep(300_000)
            check(ProcessSweep.isAlive(oc.processIdentifier), "stand-in leftover running")
            HelperDaemon.endOwnProcesses(includeChildren: false)
            usleep(300_000)
            check(!ProcessSweep.isAlive(oc.processIdentifier), "leftover openconnect ended by the start sweep")
            check(ProcessSweep.isAlive(tail.processIdentifier), "an unrelated process with the path is left alone")
            tail.terminate()
        case "journal-at-start":
            // §26.3: a dead session's route journal is undone at daemon
            // start when it is from this boot, dropped when it is not.
            let support = TestSeam.supportDir!
            try? FileManager.default.createDirectory(at: support, withIntermediateDirectories: true)
            let journal = support.appendingPathComponent("route-state")
            check(CLIOrchestrator.undoJournalAtStart(supportDir: support) == "none",
                  "nothing to do without a journal")
            try! "AC_BOOT=\(BootSession.id ?? "")\nAC_TUN=utun7\n"
                .write(to: journal, atomically: true, encoding: .utf8)
            check(CLIOrchestrator.undoJournalAtStart(supportDir: support) == "restored",
                  "journal from this boot undone in the no-routes seam")
            check(!FileManager.default.fileExists(atPath: journal.path), "journal gone after the restore")
            try! "AC_BOOT=00000000-0000-0000-0000-000000000000\nAC_TUN=utun7\n"
                .write(to: journal, atomically: true, encoding: .utf8)
            check(CLIOrchestrator.undoJournalAtStart(supportDir: support) == "dropped",
                  "journal from another boot dropped, not replayed")
            check(!FileManager.default.fileExists(atPath: journal.path), "stale journal removed")
        case "direct-routes-journal":
            // §26.5: every direct host route is journalled before it is
            // added and taken out on stop, at start or by the reset.
            let support = TestSeam.supportDir!
            try? FileManager.default.createDirectory(at: support, withIntermediateDirectories: true)
            let journal = support.appendingPathComponent("direct-routes")
            let routes = DirectRoutes(supportDir: support, noRoutes: true)
            routes.add(["203.0.113.5", "203.0.113.6", "not-an-ip"], via: "192.168.1.1")
            routes.add(["203.0.113.5"], via: "192.168.1.1")
            let text = (try? String(contentsOf: journal, encoding: .utf8)) ?? ""
            let lines = text.split(separator: "\n")
            check(lines.first == Substring("boot " + (BootSession.id ?? "")), "journal records the boot")
            check(lines.count == 3, "two routes journalled once each, junk ignored")
            routes.removeAll()
            check(!FileManager.default.fileExists(atPath: journal.path), "journal gone after stop")
            routes.add(["203.0.113.7"], via: "192.168.1.1")
            check(DirectRoutes.undoAtStart(supportDir: support, noRoutes: true) == "removed 1",
                  "a dead session's routes from this boot are undone at start")
            try! "boot 00000000-0000-0000-0000-000000000000\n203.0.113.8 192.168.1.1\n"
                .write(to: journal, atomically: true, encoding: .utf8)
            check(DirectRoutes.undoAtStart(supportDir: support, noRoutes: true) == "dropped",
                  "another boot's journal is only dropped")
            check(DirectRoutes.undoAtStart(supportDir: support, noRoutes: true) == "none", "then nothing left")
            // §26.13: the list's networks share the journal.
            routes.add(["10.20.0.0/16", "10.20.0.0/40", "203.0.113.9"], via: "192.168.1.1")
            let mixed = ((try? String(contentsOf: journal, encoding: .utf8)) ?? "").split(separator: "\n")
            check(mixed.contains("10.20.0.0/16 192.168.1.1") && mixed.count == 3,
                  "a network journalled like an address, a bad prefix ignored")
            routes.remove(["10.20.0.0/16"])
            check(!routes.addresses.contains("10.20.0.0/16") && routes.addresses.contains("203.0.113.9"),
                  "a removed network is no longer routed")
            let afterRemoval = (try? String(contentsOf: journal, encoding: .utf8)) ?? ""
            check(!afterRemoval.contains("10.20.0.0/16"), "removed network also leaves the journal (§48)")
            check(DirectRoutes.undoAtStart(supportDir: support, noRoutes: true) == "removed 1",
                  "only the remaining address is undone; removed routes are not deleted twice")
            // §28.5: a wider network around the LAN is routed, the LAN itself and its parts are not.
            let lan = IPv4.range("192.168.50.0/24")
            check(DirectRoutes.networksToRoute(["192.168.0.0/16", "192.168.50.0/24", "192.168.50.128/25", "10.9.0.0/16"],
                                               attached: [lan!]) == ["192.168.0.0/16", "10.9.0.0/16"],
                  "the LAN's supernet is routed, the LAN and its subnets are not")
            // §30.2: every attached network counts (Wi-Fi beside Ethernet).
            check(DirectRoutes.networksToRoute(["192.168.20.0/22", "192.168.30.0/23", "172.16.0.0/12"],
                                               attached: [IPv4.range("192.168.20.0/22")!,
                                                          IPv4.range("192.168.30.0/23")!]) == ["172.16.0.0/12"],
                  "no attached network is routed via another interface's router")
        case "direct-table":
            // Plan v2 (§25.8): local DNS servers and the direct table.
            let holder = NetworkGuard.shared.newOwnHolder()
            let inputs = NetworkGuard.Inputs(
                tunnelIf: "utun99", gatewayIps: ["198.51.100.7"], physicalIf: "en0",
                allowNetworks: ["192.168.0.0/16"],
                localDNSServers: ["192.168.1.1"], directTable: true)
            check(NetworkGuard.shared.apply(holder: holder, connected: false, inputs: inputs) == nil,
                  "split set loaded")
            let tableOps = { pfLog().filter { $0.contains("-t ac_direct -T") } }
            check(NetworkGuard.shared.addDirect(["203.0.113.20", "2001:db8::5"]), "addresses added")
            check(tableOps().last == "-a com.apple/300.AlwaysConnect -t ac_direct -T add 203.0.113.20 2001:db8::5",
                  "pf table add issued (\(tableOps().last ?? "-"))")
            let before = tableOps().count
            check(NetworkGuard.shared.addDirect(["203.0.113.20"]), "re-adding a known address succeeds")
            check(tableOps().count == before, "...without another pfctl call")
            check(!NetworkGuard.shared.addDirect(["203.0.113.21", "not-an-ip"]), "an invalid entry fails the call")
            check(!NetworkGuard.shared.directAddressesLocked.contains("203.0.113.21"), "...and adds nothing")
            NetworkGuard.shared.removeDirect(["203.0.113.20"])
            check(tableOps().last == "-a com.apple/300.AlwaysConnect -t ac_direct -T delete 203.0.113.20",
                  "pf table delete issued")
            check(NetworkGuard.shared.directAddressesLocked == ["2001:db8::5"], "table contents tracked")
            // Reload with bypasses inactive, replace the complete persistent
            // table, then enable bypasses. Never grant a partial old table.
            var moved = inputs
            moved.localDNSServers = ["10.0.0.1"]
            check(NetworkGuard.shared.apply(holder: holder, connected: false, inputs: moved) == nil, "reloaded")
            let log = pfLog()
            let lastLoad = log.lastIndex { $0.contains(" -f ") } ?? -1
            let replacements = log.indices.filter { log[$0] == "-a com.apple/300.AlwaysConnect -t ac_direct -T replace 2001:db8::5" }
            check(replacements.contains { $0 < lastLoad } && replacements.contains { $0 > lastLoad },
                  "complete table reconciled before and after the full rule reload")
            let saved = (try? String(contentsOf: guardFile, encoding: .utf8)) ?? ""
            check(saved.contains("2001:db8::5") && saved.contains("10.0.0.1"), "table and DNS servers in guard.json")
            NetworkGuard.shared.release(holder: nil, reason: NetworkGuard.Reason.user)
            check(pfLog().contains("-a com.apple/300.AlwaysConnect -F Tables"), "release empties the anchor's tables")
            check(NetworkGuard.shared.directAddressesLocked.isEmpty, "table forgotten on release")
            assertReleased("direct-table")
        case "direct-before-hold":
            // Added while nothing is held: kept, loaded with the next set.
            check(NetworkGuard.shared.addDirect(["203.0.113.40"]), "accepted while not holding")
            check(!pfLog().contains { $0.contains("-T add") }, "no pf call while no table is loaded")
            let holder = NetworkGuard.shared.newOwnHolder()
            var inputs = NetworkGuard.Inputs(
                tunnelIf: "utun99", gatewayIps: ["198.51.100.7"], physicalIf: "en0",
                allowNetworks: [])
            inputs.directTable = true
            _ = NetworkGuard.shared.apply(holder: holder, connected: false, inputs: inputs)
            check(pfLog().contains("-a com.apple/300.AlwaysConnect -t ac_direct -T replace 203.0.113.40"),
                  "loaded with the first set that declares the table")
            check(disconnect(session), "disconnect replied")
            assertReleased("direct-before-hold")
        case "direct-adopt":
            // A restart remembers old contents for reconciliation, while
            // keeping dynamic bypasses inactive until a new session owns them.
            var record = NetworkGuard.Record(
                bootSession: BootSession.id ?? "", token: "10077", holder: "own:9", connected: false,
                inputs: .init(tunnelIf: "utun99", gatewayIps: ["198.51.100.7"], physicalIf: "en0",
                              allowNetworks: [], localDNSServers: ["192.168.1.1"],
                              directTable: true))
            record.direct = ["203.0.113.30"]
            try? FileManager.default.createDirectory(at: guardFile.deletingLastPathComponent(),
                                                     withIntermediateDirectories: true)
            try! JSONEncoder().encode(record).write(to: guardFile)
            NetworkGuard.shared.adoptAtStart()
            check(NetworkGuard.shared.isHoldingLocked, "adopted")
            check(pfLog().contains("-a com.apple/300.AlwaysConnect -t ac_direct -T add 203.0.113.30"),
                  "direct table re-added after the restart")
            check(NetworkGuard.shared.directAddressesLocked == ["203.0.113.30"], "contents known again")
            check(!lastRules().contains("pass out quick to <ac_direct>"), "restart retains base protection without stale bypasses")
            check(waitFor(5) { !NetworkGuard.shared.isHoldingLocked }, "released after the grace period")
            assertReleased("direct-adopt", adoptedReferences: 1)
        case "old-record":
            // A guard.json from before plan v2 (no localDNSServers,
            // directTable, direct), left by the version that still drove
            // Cisco's own client (§124), decodes and is adopted; with no
            // App it ends after the grace period like any other.
            writeCiscoClientRecord(connected: false, token: "10088")
            NetworkGuard.shared.adoptAtStart()
            check(NetworkGuard.shared.isHoldingLocked, "older record adopted")
            check(waitFor(5) { !NetworkGuard.shared.isHoldingLocked }, "released after the grace period")
            assertReleased("old-record", adoptedReferences: 1)
        case "old-cisco-hold-takeover":
            // §124, spec/vm-tests/cases.toml OWN-10: the App was updated
            // while the removed Cisco-client connection held the network.
            // The new service adopts that hold, the first own connection
            // takes it over without a gap, and disconnecting ends it.
            writeCiscoClientRecord(connected: true, token: "10099")
            NetworkGuard.shared.adoptAtStart()
            check(NetworkGuard.shared.isHoldingLocked && lastRules().contains("block drop out quick all"),
                  "the old version's hold blocks after the service swap")
            check(prepareRelay(session, gateway: "198.51.100.9"), "relay prepared")
            check(connect(session) == true, "own connection accepted")
            check(waitFor(10) { status(session) == SessionDriverClient.State.connected.rawValue }, "own tunnel up")
            check(NetworkGuard.shared.holderLocked?.hasPrefix("own:") == true,
                  "the new engine holds the network (\(NetworkGuard.shared.holderLocked ?? "-"))")
            check(!pfLog().contains("-a com.apple/300.AlwaysConnect -F rules"), "never released in between")
            check(disconnect(session), "disconnect replied")
            _ = waitFor(15) {
                (sync { reply in session.getSessionInfo { reason, _ in reply(reason) } } ?? 0) == 1
            }
            assertReleased("old-cisco-hold-takeover", adoptedReferences: 1)
        case "takeover-adopted":
            // §30.1, user 2026-11-06: the service restarted under a live
            // session; the App reconnects and its relay resolved the
            // gateway's OTHER address. The new engine takes the adopted
            // set over before its login, letting the new address through.
            writeOwnRecord(connected: true)
            NetworkGuard.shared.adoptAtStart()
            check(NetworkGuard.shared.holderLocked == "own:9", "adopted the old engine's set")
            assertProtection(session, "engine_less_hold", held: true, rules: true)
            check(lastRules().contains("198.51.100.7"), "adopted set passes the old gateway")
            // The App supplies the currently detected LAN. An old journal
            // alone must not authorise keeping obsolete network exceptions.
            let currentLAN: Bool? = sync { reply in session.updateAllowNetworks(["192.168.1.0/24"], withReply: reply) }
            check(currentLAN == true, "current LAN supplied before takeover")
            check(prepareRelay(session, gateway: "198.51.100.9"), "relay prepared with another gateway address")
            setenv("FAKE_CONNECT_DELAY", "3", 1)
            check(connect(session) == true, "reconnect accepted")
            check(waitFor(2) { NetworkGuard.shared.holderLocked == "own:1" }, "new engine holds the set before its login")
            let rules = lastRules()
            check(rules.contains("198.51.100.9") && !rules.contains("198.51.100.7"),
                  "the held set now passes the new gateway address only")
            check(rules.contains("192.168.1.0/24"), "the LAN stays allowed")
            check(!pfLog().contains("-a com.apple/300.AlwaysConnect -F rules"), "never released in between")
            check(waitFor(2) { status(session) == SessionDriverClient.State.reconnecting.rawValue },
                  "shown as a drop being recovered, not a fresh login (\(status(session)))")
            assertProtection(session, "reconnecting", held: true, rules: true)
            check(waitFor(10) { status(session) == SessionDriverClient.State.connected.rawValue }, "tunnel up")
            assertProtection(session, "connected", held: false, rules: true)
            check(disconnect(session), "disconnect replied")
            _ = waitFor(15) {
                (sync { reply in session.getSessionInfo { reason, _ in reply(reason) } } ?? 0) == 1
            }
            assertReleased("takeover-adopted", adoptedReferences: 1)
            assertProtection(session, "disconnected", held: false, rules: false)
        case "takeover-replace":
            // §30.1: a new relay of the same App (reopened, or another
            // gateway address) replaces the engine without opening the
            // network in between, and without logging the session off.
            let signals = root.appendingPathComponent("signals.log")
            setenv("FAKE_SIGNAL_LOG", signals.path, 1)
            check(prepareRelay(session, gateway: "198.51.100.7"), "first relay")
            check(connect(session) == true, "first connection accepted")
            check(waitFor(10) { status(session) == SessionDriverClient.State.connected.rawValue }, "first tunnel up")
            let flushesBefore = pfLog().filter { $0.contains("-F rules") }.count
            check(prepareRelay(session, gateway: "198.51.100.9"), "second relay, other gateway address")
            setenv("FAKE_CONNECT_DELAY", "3", 1)
            check(connect(session) == true, "replacement accepted")
            check(waitFor(8) { lastRules().contains("198.51.100.9") }, "new engine took the set over")
            check(pfLog().filter { $0.contains("-F rules") }.count == flushesBefore,
                  "the set was never released during the handover")
            check(((try? String(contentsOf: signals, encoding: .utf8)) ?? "").contains("HUP"),
                  "old openconnect left without logging off (SIGHUP)")
            check(waitFor(10) { status(session) == SessionDriverClient.State.connected.rawValue }, "second tunnel up")
            check(disconnect(session), "disconnect replied")
            _ = waitFor(15) {
                (sync { reply in session.getSessionInfo { reason, _ in reply(reason) } } ?? 0) == 1
            }
            assertReleased("takeover-replace")
        case "protection-off-adopted":
            // §30.1: 断线保护 switched off with no engine running lets go
            // of a set the restarted service adopted.
            writeOwnRecord(connected: false)
            NetworkGuard.shared.adoptAtStart()
            check(NetworkGuard.shared.isHoldingLocked, "adopted")
            let r: Bool? = sync { reply in session.setDropProtection(false, withReply: reply) }
            check(r == true, "switch-off replied")
            check(!NetworkGuard.shared.isHoldingLocked, "the adopted set is gone")
            assertReleased("protection-off-adopted", adoptedReferences: 1)
        case "own-login-challenge":
            // §126: gateway asks for a one-time code after the password;
            // HelperSession exposes the question and forwards the answer once,
            // and stops without auto-retry if the code is refused.
            func challenge() -> (Bool, String)? {
                sync { reply in session.getLoginChallenge { pending, question in reply((pending, question)) } }
            }
            func answer(_ code: String) -> Bool? {
                sync { reply in session.answerLoginChallenge(code, withReply: reply) }
            }
            func detail() -> String {
                sync { reply in session.getStatus { _, d in reply(d) } } ?? ""
            }
            check(challenge()?.0 == false, "no challenge before login")
            check(answer("123456") == false, "answer refused before login")
            setenv("FAKE_CHALLENGE", "123456", 1)
            defer { unsetenv("FAKE_CHALLENGE") }
            check(connect(session) == true, "challenge login accepted")
            check(waitFor(8) { challenge()?.0 == true }, "service surfaces pending gateway challenge")
            check(challenge()?.1 == "Open token app -> enter 6-digit code.",
                  "gateway prompt decoded: \(challenge()?.1 ?? "")")
            check(detail() == "网关要求输入验证码", "status detail reports pending challenge (\(detail()))")
            check(answer("   ") == false && answer("12\n34") == false, "blank or multi-line answer refused")
            check(challenge()?.0 == true, "challenge stays pending after rejected input")
            check(answer(" 123456 ") == true, "valid code accepted once")
            check(challenge()?.0 == false && answer("123456") == false, "one answer per challenge")
            check(waitFor(10) { status(session) == SessionDriverClient.State.connected.rawValue },
                  "tunnel connects after challenge answer")
            check(disconnect(session), "disconnect replied")
            _ = waitFor(15) {
                (sync { reply in session.getSessionInfo { reason, _ in reply(reason) } } ?? 0) == 1
            }
            assertReleased("own-login-challenge")
            // Wrong code: stops with AuthFailure (2), never auto-retried.
            setenv("FAKE_CHALLENGE", "654321", 1)
            check(connect(session) == true, "second challenge login accepted")
            check(waitFor(8) { challenge()?.0 == true }, "second challenge pending")
            check(answer("000000") == true, "wrong code forwarded")
            check(waitFor(10) { status(session) == SessionDriverClient.State.disconnected.rawValue },
                  "refused code stops login")
            let terminalReason: Int? = sync { reply in session.getSessionInfo { reason, _ in reply(reason) } }
            check(terminalReason == 2, "refused code reports AuthFailure (got \(terminalReason ?? -1))")
            check(detail().hasPrefix("二次验证没有通过"), "refused code detail: \(detail())")
            check(disconnect(session), "cleanup after refused code")
        case "held-allow-update":
            // §30.1: held with no engine, the App's new LAN gets through.
            writeOwnRecord(connected: false)
            NetworkGuard.shared.adoptAtStart()
            let r: Bool? = sync { reply in session.updateAllowNetworks(["172.31.0.0/16"], withReply: reply) }
            check(r == true, "update accepted with no engine")
            check(lastRules().contains("172.31.0.0/16") && !lastRules().contains("192.168.1.0/24"),
                  "the held set passes the new LAN instead of the old one")
            check(NetworkGuard.shared.isHoldingLocked, "still held")
            check(disconnect(session), "disconnect replied")
            assertReleased("held-allow-update", adoptedReferences: 1)
        case "status-reads-never-wait-for-slow-pfctl":
            // §141: read-only XPC status queries must return from the published
            // read snapshot without waiting behind HelperSession.queue or a 4s pfctl.
            writeOwnRecord(connected: false)
            NetworkGuard.shared.adoptAtStart()
            check(NetworkGuard.shared.isHoldingLocked, "adopted hold before slow pfctl")
            setenv("FAKE_PFCTL_SLEEP_ON_LOAD", "4", 1)
            defer { unsetenv("FAKE_PFCTL_SLEEP_ON_LOAD") }
            let updateDone = DispatchSemaphore(value: 0)
            let updateStarted = Date()
            var updateElapsed: TimeInterval = 0
            session.updateAllowNetworks(["172.31.0.0/16"]) { _ in
                updateElapsed = Date().timeIntervalSince(updateStarted)
                updateDone.signal()
            }
            // Wait until HelperSession.queue is inside the 4s pfctl call.
            usleep(300_000)
            let readStarted = Date()
            let st: Int? = sync { reply in session.getStatus { code, _ in reply(code) } }
            let info: Int? = sync { reply in session.getSessionInfo { reason, _ in reply(reason) } }
            let held: Bool? = sync { session.getNetworkHeld(withReply: $0) }
            let ownHeld: Bool? = sync { session.getOwnProtectionHeld(withReply: $0) }
            let egress: String? = sync { session.getEgressStatus(withReply: $0) }
            let split: String? = sync { session.getSplitStatus(withReply: $0) }
            let activity: Int? = sync { reply in session.getSplitActivity { _, count, _ in reply(count) } }
            let stats: String? = sync { reply in session.getStats { a, _, _ in reply("\(a)") } }
            let readElapsed = Date().timeIntervalSince(readStarted)
            check(st != nil && info != nil && held == true && ownHeld == true
                  && egress != nil && split != nil && activity != nil && stats != nil,
                  "all eight read-only XPC queries replied while pfctl was blocked")
            check(readElapsed < 0.8,
                  "all eight read-only XPC queries returned within 0.8s (took \(String(format: "%.3f", readElapsed))s)")
            check(updateDone.wait(timeout: .now() + 8) == .success && updateElapsed >= 3.0,
                  "slow pfctl update actually held the writer queue for >=3s (\(String(format: "%.2f", updateElapsed))s)")
            unsetenv("FAKE_PFCTL_SLEEP_ON_LOAD")
            check(disconnect(session), "disconnect replied after slow pfctl")
            assertReleased("status-reads-never-wait-for-slow-pfctl", adoptedReferences: 1)
        case "drop-protection-off-flushes-before-egress-restart":
            // §141: turning drop protection off while egress protection is active
            // must flush PF and clear own-protection hold BEFORE replying/restarting
            // so status never shows drop_protection.on=false + holding=true.
            let group = EgressProtection.Group(id: 1, name: "Fixture", enabled: true,
                sites: ["site.example"], expect: ["ZZ"])
            check(prepareRelay(session, gateway: "198.51.100.7"), "relay prepared")
            check(connect(session) == true && waitFor(10) { status(session) == 4 }, "own tunnel up")
            let json = String(decoding: try! JSONEncoder().encode(EgressProtection(enabled: true, groups: [group])), as: UTF8.self)
            check(sync { reply in session.setEgressProtection(json, withReply: reply) } == true, "egress enabled while connected")
            check(NetworkGuard.shared.isBlockingOwnSnapshot, "PF holds while restarting for egress")
            check(sync { session.setDropProtection(false, withReply: $0) } == true, "drop protection turned off")
            let ownHeldAfter: Bool? = sync { session.getOwnProtectionHeld(withReply: $0) }
            let loadedAfter = (try? String(contentsOf: root.appendingPathComponent("current.rules"), encoding: .utf8)) ?? ""
            check(ownHeldAfter == false && !NetworkGuard.shared.isBlockingOwnSnapshot && !NetworkGuard.shared.isHoldingLocked,
                  "PF hold cleared immediately when setDropProtection(false) replied (ownHeld=\(String(describing: ownHeldAfter)))")
            check(!loadedAfter.contains("block drop out quick all"),
                  "blocking rule flushed before setDropProtection(false) replied")
            check(disconnect(session), "disconnect replied")
            assertReleased("drop-protection-off-flushes-before-egress-restart")
        case "drop-protection-off-mid-load":
            // HelperDaemon.swift:836: turning drop protection off with no engine
            // while a first PF load (adoptAtStart / installLogin) is mid-pfctl.
            setenv("FAKE_PFCTL_SLEEP_ON_LOAD", "0.6", 1)
            defer { unsetenv("FAKE_PFCTL_SLEEP_ON_LOAD") }
            let h = NetworkGuard.shared.newOwnHolder()
            let loadDone = DispatchSemaphore(value: 0)
            DispatchQueue.global().async {
                _ = NetworkGuard.shared.installLogin(holder: h, physical: "en0", gateways: ["198.51.100.7"], port: 443, verify: false)
                loadDone.signal()
            }
            usleep(150_000)
            check(sync { session.setDropProtection(false, withReply: $0) } == true, "setDropProtection(false) replied")
            check(loadDone.wait(timeout: .now() + 5) == .success, "in-flight load finished")
            let rulesAfter = (try? String(contentsOf: root.appendingPathComponent("current.rules"), encoding: .utf8)) ?? ""
            check(!NetworkGuard.shared.isHoldingLocked && !rulesAfter.contains("block drop out quick all"),
                  "PF hold must be cleared after setDropProtection(false) during mid-load (isHolding=\(NetworkGuard.shared.isHoldingLocked))")
        case "proxy-only-mid-load":
            // HelperDaemon.swift:395 & 108 (oc_engine.rs:511): setProxyOnly(true)
            // and isIdle/localNetworkHeld while first PF load is mid-pfctl.
            setenv("FAKE_PFCTL_SLEEP_ON_LOAD", "0.6", 1)
            defer { unsetenv("FAKE_PFCTL_SLEEP_ON_LOAD") }
            let h = NetworkGuard.shared.newOwnHolder()
            let loadDone = DispatchSemaphore(value: 0)
            DispatchQueue.global().async {
                _ = NetworkGuard.shared.installLogin(holder: h, physical: "en0", gateways: ["198.51.100.7"], port: 443, verify: false)
                loadDone.signal()
            }
            usleep(150_000)
            let proxyResult: (Bool, String)? = sync { reply in session.setProxyOnly(true) { ok, err in reply((ok, err)) } }
            check(loadDone.wait(timeout: .now() + 5) == .success, "in-flight load finished")
            check(proxyResult?.0 == false && proxyResult?.1 == "网络已拦截，只开代理已暂停",
                  "setProxyOnly(true) must be rejected while PF load is in flight (got \(String(describing: proxyResult)))")
            unsetenv("FAKE_PFCTL_SLEEP_ON_LOAD")
            NetworkGuard.shared.release(holder: nil, reason: NetworkGuard.Reason.user)
        case "resolve-gateway-mid-load":
            // HelperDaemon.swift:1242 & NetworkGuard.swift: decode fail-closed on
            // nil/malformed JSON, explicit "disabled" allowed, pre-login invalidates
            // existing gateway leases, and resolveGatewayIPv4 waits for slow installLogin.
            check(NetworkGuard.decodeGatewayLookupContext(nil) == .blocked,
                  "missing gateway lookup JSON must fail closed (.blocked)")
            check(NetworkGuard.decodeGatewayLookupContext("{malformed") == .blocked,
                  "malformed gateway lookup JSON must fail closed (.blocked)")
            check(NetworkGuard.decodeGatewayLookupContext("{\"status\":\"unknown\"}") == .blocked,
                  "unknown gateway lookup status must fail closed (.blocked)")
            check(NetworkGuard.decodeGatewayLookupContext("{\"status\":\"disabled\"}") == .allowed(nil),
                  "explicit disabled status permits gateway lookup")
            let earlyLease = ac_gateway_claim()
            check(earlyLease != nil && ac_gateway_active(earlyLease!), "gateway lease active before installLogin")
            setenv("FAKE_PFCTL_SLEEP_ON_LOAD", "0.6", 1)
            defer { unsetenv("FAKE_PFCTL_SLEEP_ON_LOAD") }
            let h = NetworkGuard.shared.newOwnHolder()
            let loadDone = DispatchSemaphore(value: 0)
            DispatchQueue.global().async {
                _ = NetworkGuard.shared.installLogin(holder: h, physical: "en0", gateways: ["198.51.100.7"], port: 443, verify: false)
                loadDone.signal()
            }
            usleep(150_000)
            let started = Date()
            let ips: [String]? = sync { session.resolveGatewayIPv4("localhost", withReply: $0) }
            let elapsed = Date().timeIntervalSince(started)
            check(loadDone.wait(timeout: .now() + 5) == .success, "in-flight load finished")
            check(earlyLease != nil && !ac_gateway_active(earlyLease!),
                  "installLogin must invalidate gateway lease claimed before the block")
            if let earlyLease { ac_gateway_free(earlyLease) }
            // On v0.7.35 it returns immediately or resolves via lease without waiting for installLogin!
            check(ips == [] && elapsed >= 0.35,
                  "resolveGatewayIPv4 must wait for in-flight login hold and return [] (ips=\(String(describing: ips)), elapsed=\(String(format: "%.3f", elapsed))s)")
            unsetenv("FAKE_PFCTL_SLEEP_ON_LOAD")
            NetworkGuard.shared.release(holder: nil, reason: NetworkGuard.Reason.user)
        case "update-allow-networks-mid-load":
            // HelperDaemon.swift:1011: updateHeldAllowNetworks during slow installLogin
            // must wait for state.lock() and return loginHeld == true (skipping DNS flush).
            setenv("FAKE_PFCTL_SLEEP_ON_LOAD", "0.6", 1)
            defer { unsetenv("FAKE_PFCTL_SLEEP_ON_LOAD") }
            let h = NetworkGuard.shared.newOwnHolder()
            let loadDone = DispatchSemaphore(value: 0)
            DispatchQueue.global().async {
                _ = NetworkGuard.shared.installLogin(holder: h, physical: "en0", gateways: ["198.51.100.7"], port: 443, verify: false)
                loadDone.signal()
            }
            usleep(150_000)
            let loginHeld = NetworkGuard.shared.updateHeldAllowNetworks(["10.0.0.0/8"])
            check(loadDone.wait(timeout: .now() + 5) == .success, "in-flight load finished")
            check(loginHeld, "updateHeldAllowNetworks during mid-load login hold must return loginHeld=true")
            check(sync { session.updateAllowNetworks(["10.0.0.0/8"], withReply: $0) } == true, "updateAllowNetworks replied")
            unsetenv("FAKE_PFCTL_SLEEP_ON_LOAD")
            NetworkGuard.shared.release(holder: nil, reason: NetworkGuard.Reason.user)
        case "owner-gone-mid-load":
            // HelperDaemon.swift:352: App crashes while first PF load is in flight
            // with activeParameters == nil && pendingLogin == nil.
            setenv("FAKE_PFCTL_SLEEP_ON_LOAD", "0.6", 1)
            defer { unsetenv("FAKE_PFCTL_SLEEP_ON_LOAD") }
            let fakeApp = root.appendingPathComponent("AlwaysConnect.app")
            try? FileManager.default.createDirectory(at: fakeApp, withIntermediateDirectories: true)
            session.harnessOwner(attached: true, appPath: fakeApp.path)
            let h = NetworkGuard.shared.newOwnHolder()
            let loadDone = DispatchSemaphore(value: 0)
            DispatchQueue.global().async {
                _ = NetworkGuard.shared.installLogin(holder: h, physical: "en0", gateways: ["198.51.100.7"], port: 443, verify: false)
                loadDone.signal()
            }
            usleep(150_000)
            session.harnessOwner(attached: false)
            check(loadDone.wait(timeout: .now() + 5) == .success, "in-flight load finished")
            check(relaunches() == 1, "ownerGone during mid-load must relaunch App (relaunches=\(relaunches()))")
            unsetenv("FAKE_PFCTL_SLEEP_ON_LOAD")
            NetworkGuard.shared.release(holder: nil, reason: NetworkGuard.Reason.user)
        case "drop-off-queued-no-ghost-reload", "drop-off-then-proxy-only", "drop-off-crash-restart-clean", "drop-protection-rapid-toggles":
            // §144.4: turning drop protection off while the engine is in a slow pfctl
            // load with queued AllowNetworks events must never ghost-reload PF, never
            // leave guard.json for crash-restart adoption, never block an immediate
            // proxy-only start, and rapid off->on->off / on->off->on must converge.
            check(sync { session.setDirectRuleText("full:direct.example\ndirectnet:203.0.113.0/24", withReply: $0) } == true, "split rules set")
            check(sync { session.updateAllowNetworks(["192.168.0.0/16", "198.51.100.9/32"], withReply: $0) } == true, "initial allowlist set")
            check(connect(session) == true && waitFor(10) { status(session) == 4 && NetworkGuard.shared.isHoldingLocked }, "connected with PF held")
            setenv("FAKE_PFCTL_SLEEP_ON_LOAD", "0.35", 1)
            defer { unsetenv("FAKE_PFCTL_SLEEP_ON_LOAD") }
            check(sync { session.updateAllowNetworks(["192.168.10.0/24", "198.51.100.9/32"], withReply: $0) } == true, "queued reload 1")
            check(sync { session.updateAllowNetworks(["192.168.20.0/24", "198.51.100.9/32"], withReply: $0) } == true, "queued reload 2")
            usleep(120_000)
            if scenario == "drop-protection-rapid-toggles" {
                // Case A: on -> off -> on while queued loads are running.
                check(sync { session.setDropProtection(false, withReply: $0) } == true, "on->off->on: off replied")
                check(sync { session.setDropProtection(true, withReply: $0) } == true, "on->off->on: on replied")
                unsetenv("FAKE_PFCTL_SLEEP_ON_LOAD")
                check(waitFor(5) { NetworkGuard.shared.isHoldingLocked }, "on->off->on: PF hold re-established")
                let loadedOn = (try? String(contentsOf: root.appendingPathComponent("current.rules"), encoding: .utf8)) ?? ""
                check(loadedOn.contains("block drop out quick all"), "on->off->on: blocking rule present")
                // Case B: off -> on -> off with queued reload in flight.
                setenv("FAKE_PFCTL_SLEEP_ON_LOAD", "0.3", 1)
                check(sync { session.updateAllowNetworks(["192.168.30.0/24", "198.51.100.9/32"], withReply: $0) } == true, "off->on->off: queued reload 1")
                check(sync { session.updateAllowNetworks(["192.168.40.0/24", "198.51.100.9/32"], withReply: $0) } == true, "off->on->off: queued reload 2")
                usleep(100_000)
                let toggleStart = Date()
                check(sync { session.setDropProtection(false, withReply: $0) } == true, "off->on->off: first off replied")
                check(sync { session.setDropProtection(true, withReply: $0) } == true, "off->on->off: mid on replied")
                check(sync { session.setDropProtection(false, withReply: $0) } == true, "off->on->off: final off replied")
                unsetenv("FAKE_PFCTL_SLEEP_ON_LOAD")
                let flushIndex = pfLog().lastIndex { $0.contains("-F rules") } ?? -1
                usleep(600_000)
                let elapsed = Date().timeIntervalSince(toggleStart)
                check(!NetworkGuard.shared.isHoldingLocked && elapsed < 5.0,
                      "off->on->off: direct restored within 5s (\(String(format: "%.3f", elapsed))s)")
                let afterFinalFlush = flushIndex >= 0 ? Array(pfLog()[(flushIndex + 1)...]) : []
                let ghost = afterFinalFlush.filter { $0.contains(" -f ") || $0 == "-E" }
                check(ghost.isEmpty, "off->on->off: no ghost PF reload after final off (found \(ghost))")
                check(disconnect(session), "disconnect replied")
                assertReleased(scenario)
            } else {
                let dropStart = Date()
                let readStarted = Date()
                let stCode: Int? = sync { reply in session.getStatus { code, _ in reply(code) } }
                let readElapsed = Date().timeIntervalSince(readStarted)
                check(stCode != nil && readElapsed < 1.0, "status responsive under slow pfctl (\(String(format: "%.3f", readElapsed))s)")
                check(sync { session.setDropProtection(false, withReply: $0) } == true, "setDropProtection(false) replied")
                unsetenv("FAKE_PFCTL_SLEEP_ON_LOAD")
                let flushIndex = pfLog().lastIndex { $0.contains("-F rules") } ?? -1
                // Let queued engine events fully drain.
                usleep(700_000)
                let dropElapsed = Date().timeIntervalSince(dropStart)
                check(!NetworkGuard.shared.isHoldingLocked && !CLIOrchestrator.localNetworkHeldLocked() && dropElapsed < 5.0,
                      "direct network stays clear within 5s (\(String(format: "%.3f", dropElapsed))s)")
                let afterFlush = flushIndex >= 0 ? Array(pfLog()[(flushIndex + 1)...]) : []
                let ghost = afterFlush.filter { $0.contains(" -f ") || $0 == "-E" }
                check(ghost.isEmpty, "no ghost PF reload after drop-protection off (found \(ghost))")
                check(!FileManager.default.fileExists(atPath: guardFile.path), "guard.json not recreated by queued events")
                if scenario == "drop-off-then-proxy-only" {
                    // Disconnect and immediately enable proxy-only: must never fail with "恢复网络".
                    check(disconnect(session), "disconnect after drop-off replied")
                    check(waitFor(5) { status(session) == 0 && statusDetail(session) == "" }, "disconnected")
                    let proxyRes: (Bool, String)? = sync { reply in session.setProxyOnly(true) { ok, err in reply((ok, err)) } }
                    check(proxyRes?.0 == true && proxyRes?.1.contains("恢复网络") != true,
                          "proxy-only starts cleanly right after drop-off (got \(String(describing: proxyRes)))")
                    _ = sync { reply in session.setProxyOnly(false) { ok, _ in reply(ok) } }
                } else if scenario == "drop-off-crash-restart-clean" {
                    // Simulate helper crash + restart adoption while no hold exists:
                    // must stay unblocked (no ghost guard.json adopted).
                    NetworkGuard.shared.adoptAtStart()
                    let loadedAfterAdopt = (try? String(contentsOf: root.appendingPathComponent("current.rules"), encoding: .utf8)) ?? ""
                    check(!NetworkGuard.shared.isHoldingLocked && !loadedAfterAdopt.contains("block drop out quick all"),
                          "restart adoptAtStart after drop-off must not block network")
                    check(disconnect(session), "disconnect replied")
                } else {
                    check(disconnect(session), "disconnect replied")
                }
                assertReleased(scenario)
            }
        case "disconnect-reconnect-same-server", "disconnect-reconnect-switch-server", "disconnect-connect-disconnect":
            // §145.1: disconnecting while the old engine is still winding down
            // must hand it off to stoppingEngine so an immediate same- or
            // different-server reconnect logs in once and cannot be clobbered
            // by late disconnected callbacks, while disconnect->connect->disconnect
            // ends disconnected with direct network restored within 5 s.
            let credLog = root.appendingPathComponent("creds.log")
            let readCreds: () -> [String] = {
                let text = (try? String(contentsOf: credLog, encoding: .utf8)) ?? ""
                return text.split(separator: "\n").map(String.init)
            }
            setenv("FAKE_CREDENTIAL_LOG", credLog.path, 1)
            setenv("FAKE_STOP_DELAY", "1.5", 1)
            defer {
                unsetenv("FAKE_CREDENTIAL_LOG")
                unsetenv("FAKE_STOP_DELAY")
            }
            let initialServer = scenario == "disconnect-reconnect-switch-server" ? "vpn-a.example.test" : "vpn.example.test"
            let initialGroup = scenario == "disconnect-reconnect-same-server" ? "" : "GroupA"
            check(sync { reply in
                session.connect(server: initialServer, group: initialGroup, username: "u", password: "p", withReply: reply)
            } == true, "initial connect accepted")
            check(waitFor(10) { status(session) == 4 && NetworkGuard.shared.isHoldingLocked }, "initial session connected with PF held")
            check(readCreds().count == 1, "initial session logged in once (got \(readCreds().count))")

            let disconnectStart = Date()
            check(disconnect(session), "first disconnect replied")
            let disconnectElapsed = Date().timeIntervalSince(disconnectStart)
            check(!NetworkGuard.shared.isHoldingLocked && disconnectElapsed < 5.0,
                  "first disconnect released PF within 5s (\(String(format: "%.3f", disconnectElapsed))s)")

            if scenario == "disconnect-connect-disconnect" {
                final class ReplyBox {
                    let lock = NSLock()
                    var value: Bool?
                }
                let connectDone = DispatchSemaphore(value: 0)
                let box = ReplyBox()
                session.connect(server: initialServer, group: initialGroup, username: "u", password: "p") { ok in
                    box.lock.lock(); box.value = ok; box.lock.unlock()
                    connectDone.signal()
                }
                usleep(80_000)
                check(disconnect(session), "second disconnect replied")
                check(waitFor(5) {
                    status(session) == 0 && !NetworkGuard.shared.isHoldingLocked && !CLIOrchestrator.localNetworkHeldLocked()
                }, "disconnect->connect->disconnect ended disconnected with direct network")
                let totalElapsed = Date().timeIntervalSince(disconnectStart)
                check(totalElapsed < 5.0, "direct network restored within 5s (\(String(format: "%.3f", totalElapsed))s)")
                let waited = connectDone.wait(timeout: .now() + 5) == .success
                box.lock.lock(); let middleReply = box.value; box.lock.unlock()
                check(waited && middleReply == false, "superseded connect replied false (waited=\(waited), reply=\(String(describing: middleReply)))")
                usleep(800_000)
                check(status(session) == 0 && !NetworkGuard.shared.isHoldingLocked,
                      "stayed disconnected after wind-down (status=\(status(session)), holding=\(NetworkGuard.shared.isHoldingLocked))")
                check(readCreds().count == 1, "superseded connect never spawned a second login (got \(readCreds()))")
                assertReleased(scenario)
            } else {
                let nextServer = scenario == "disconnect-reconnect-switch-server" ? "vpn-b.example.test" : initialServer
                let nextGroup = scenario == "disconnect-reconnect-switch-server" ? "GroupB" : initialGroup
                check(sync { reply in
                    session.connect(server: nextServer, group: nextGroup, username: "u", password: "p", withReply: reply)
                } == true, "immediate reconnect accepted")
                check(waitFor(10) { status(session) == 4 && NetworkGuard.shared.isHoldingLocked },
                      "reconnected session reached connected with PF held")
                // Wait past the old engine's FAKE_STOP_DELAY to confirm late
                // disconnected callbacks never clobber the new connection.
                usleep(800_000)
                check(status(session) == 4 && NetworkGuard.shared.isHoldingLocked,
                      "reconnected session stayed connected after old engine wind-down (status=\(status(session)), holding=\(NetworkGuard.shared.isHoldingLocked))")
                let creds = readCreds()
                let expected = ["0|\(initialGroup)|p", "0|\(nextGroup)|p"]
                check(creds == expected, "logged in once for reconnect with no duplicate auth (got \(creds))")
                check(disconnect(session), "final disconnect replied")
                assertReleased(scenario)
            }
        case "drop-off-on-restores-identical-rules":
            // §145.1: rapid off->on while connected with drop protection on must
            // restore the complete blocking rule set within 1 s, matching the
            // exact pre-toggle rule text rather than merely checking hold state.
            let readRules: () -> String = {
                ((try? String(contentsOf: root.appendingPathComponent("current.rules"), encoding: .utf8)) ?? "")
                    .trimmingCharacters(in: .whitespacesAndNewlines)
            }
            check(sync { session.setDirectRuleText("full:direct.example\ndirectnet:203.0.113.0/24", withReply: $0) } == true, "split rules set")
            check(sync { session.updateAllowNetworks(["192.168.0.0/16", "198.51.100.9/32"], withReply: $0) } == true, "initial allowlist set")
            check(connect(session) == true && waitFor(10) {
                status(session) == 4 && NetworkGuard.shared.isHoldingLocked
                    && readRules().contains("pass out quick to <ac_direct> no state")
            }, "connected with complete split PF rules loaded")
            let beforeRules = readRules()
            check(beforeRules.contains("block drop out quick all")
                    && beforeRules.contains("192.168.0.0/16")
                    && beforeRules.contains("198.51.100.9/32")
                    && beforeRules.contains("utun99")
                    && beforeRules.contains("198.51.100.7")
                    && beforeRules.contains("pass out quick to <ac_direct> no state"),
                  "pre-toggle PF rules contain complete block, allowlist, tunnel and direct table rules")
            check(sync { session.setDropProtection(false, withReply: $0) } == true, "off replied")
            let reEnableStart = Date()
            check(sync { session.setDropProtection(true, withReply: $0) } == true, "on replied")
            var restored = false
            let deadline = reEnableStart.addingTimeInterval(1.0)
            while Date() < deadline {
                if NetworkGuard.shared.isHoldingLocked && readRules() == beforeRules {
                    restored = true
                    break
                }
                usleep(20_000)
            }
            let elapsed = Date().timeIntervalSince(reEnableStart)
            let afterRules = readRules()
            check(restored && elapsed <= 1.0,
                  "complete PF rules restored within 1s (\(String(format: "%.3f", elapsed))s)")
            check(afterRules == beforeRules,
                  "restored PF rules match pre-toggle rules verbatim")
            check(status(session) == 4, "connection remains connected after off->on")
            check(disconnect(session), "disconnect replied")
            assertReleased(scenario)
        case "disconnect-stuck-engine-becomes-idle":
            // §145.1: when a disconnecting engine's child ignores SIGTERM (or
            // stalls during stop), isIdle must hold while stopping finishes but
            // must be bounded (<= 5 s) so the background service can always exit.
            setenv("FAKE_PRECONNECT", "blocked", 1)
            defer { unsetenv("FAKE_PRECONNECT") }
            let marker = root.appendingPathComponent("preconnect.pid")
            check(connect(session) == true, "connect accepted")
            check(waitFor(5) { FileManager.default.fileExists(atPath: marker.path) }, "stuck child spawned and ignoring SIGTERM")
            check(!session.isIdle, "daemon is not idle while engine runs")
            let t0 = Date()
            check(disconnect(session), "disconnect replied")
            check(!NetworkGuard.shared.isHoldingLocked && Date().timeIntervalSince(t0) < 2.0,
                  "disconnect released PF immediately")
            check(!session.isIdle, "isIdle waits while stoppingEngine winds down")
            check(waitFor(6.5) { session.isIdle && status(session) == 0 },
                  "isIdle becomes true and state reaches disconnected within bounded stop window")
            let elapsed = Date().timeIntervalSince(t0)
            check(elapsed < 6.5, "stuck stopping engine cleared within 6.5s (\(String(format: "%.3f", elapsed))s)")
            if let text = try? String(contentsOf: marker, encoding: .utf8),
               let pid = Int32(text.trimmingCharacters(in: .whitespacesAndNewlines)) {
                check(kill(pid, 0) == -1 && errno == ESRCH, "stuck child was force-killed and reaped")
            }
        case "xpc-matrix-coverage":
            // Exercises remaining HelperSession XPC methods + CookieStore session.json recovery
            // so spec/test-matrix.toml has 0 pending items (DESIGN §147).
            let evalRes: (Int, String)? = sync { reply in
                session.evaluateRule(
                    app: "",
                    domain: "direct.example",
                    ip: "",
                    rulesJSON: #"[{"id":"1","kind":"domain","pattern":"direct.example","action":"direct","enabled":true}]"#,
                    defaultMode: 0
                ) { action, detail in reply((action, detail)) }
            }
            check(evalRes != nil && !evalRes!.1.isEmpty, "evaluateRule returned verdict (\(String(describing: evalRes)))")

            // startProxyProbe + getProxyProbeResult (valid & expired ticket paths).
            let expiredProbe: (Bool, String)? = sync { reply in
                session.getProxyProbeResult(999_999) { done, json in reply((done, json)) }
            }
            check(expiredProbe?.0 == true && expiredProbe?.1.contains("过期") == true,
                  "getProxyProbeResult reports expired ticket")
            let startedProbe: (UInt64, String)? = sync { reply in
                session.startProxyProbe("not-a-valid-proxy-line", rules: "") { ticket, err in reply((ticket, err)) }
            }
            check(startedProbe != nil && startedProbe!.0 > 0 && startedProbe!.1.isEmpty,
                  "startProxyProbe issued ticket for async probe (\(String(describing: startedProbe)))")
            var probeJSON = ""
            if let ticket = startedProbe?.0, ticket > 0 {
                let finished = waitFor(5) {
                    guard let res: (Bool, String) = sync({ reply in
                        session.getProxyProbeResult(ticket) { done, json in reply((done, json)) }
                    }), res.0 else { return false }
                    probeJSON = res.1
                    return true
                }
                check(finished && probeJSON.contains("\"fail\""),
                      "getProxyProbeResult reported invalid line failure (\(probeJSON))")
            }

            // CookieStore session.json corruption/truncation/valid round-trip.
            let cookieFile = root.appendingPathComponent("support/session.json")
            let cookieStore = CookieStore(fileURL: cookieFile)
            for bad in ["", "{", "not-json", "{\"cookie\":123}"] {
                try? bad.write(to: cookieFile, atomically: true, encoding: .utf8)
                check(cookieStore.load() == nil && cookieStore.usableRecord(for: "vpn.example") == nil,
                      "CookieStore rejects corrupt session.json (\(bad.count)B)")
            }
            cookieStore.save(cookie: "tok-123", gateway: "vpn.example", serverFingerprint: "pin-sha256:abc")
            check(cookieStore.usableRecord(for: "vpn.example")?.cookie == "tok-123", "CookieStore round-trip valid")
            check(cookieStore.usableRecord(for: "other.example") == nil, "CookieStore rejects mismatched gateway")
            cookieStore.clear()
            check(cookieStore.load() == nil, "CookieStore clear removes session.json")

            // Start a protected login + relay pin so login_port is set and relay-gated XPC methods run end-to-end.
            let preparedLogin: Bool? = sync { reply in
                session.beginProtectedLogin("vpn.example.test", candidate: "198.51.100.7") { ok, _, _ in reply(ok) }
            }
            check(preparedLogin == true, "beginProtectedLogin prepared login_port for relay rejection check")
            let relayPin = "pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            let relayCert = sync { reply in
                session.prepareRelay(gatewayIp: "198.51.100.7", serverPin: relayPin, withReply: reply)
            }
            check(relayCert != nil && !relayCert!.isEmpty, "prepareRelay returned client cert")
            check(connect(session) == true, "connect with relay pin")
            check(waitFor(5) { status(session) == 2 }, "connected for XPC matrix coverage")

            // Wrong pin must be rejected by every relay-gated XPC method.
            check(sync { session.noteRelayKeyPermission("pin-sha256:wrong", waiting: true, withReply: $0) } == false,
                  "noteRelayKeyPermission rejects wrong pin")
            check(sync { session.noteRelayDatagram("pin-sha256:wrong", flow: "4464 127.0.0.1:50000 198.51.100.1:443 en0", withReply: $0) } == false,
                  "noteRelayDatagram rejects wrong pin")
            check(sync { session.hasVerifiedRelayTunnel("pin-sha256:wrong", incident: 0, withReply: $0) } == false,
                  "hasVerifiedRelayTunnel rejects wrong pin")
            check(sync { session.recordGatewayRejection("pin-sha256:wrong", incident: 0, withReply: $0) } == false,
                  "recordGatewayRejection rejects wrong pin")
            check(sync { session.gatewayCertificateRejected("pin-sha256:wrong", withReply: $0) } == false,
                  "gatewayCertificateRejected rejects wrong pin")

            // Active pin must be accepted.
            check(sync { session.noteRelayKeyPermission(relayPin, waiting: true, withReply: $0) } == true,
                  "noteRelayKeyPermission toggles on for active pin")
            check(sync { session.noteRelayKeyPermission(relayPin, waiting: false, withReply: $0) } == true,
                  "noteRelayKeyPermission toggles off for active pin")
            _ = sync { session.noteRelayDatagram(relayPin, flow: "4464 127.0.0.1:50000 198.51.100.1:443 en0", withReply: $0) }
            let verifiedRes = sync { session.hasVerifiedRelayTunnel(relayPin, incident: 1, withReply: $0) }
            check(verifiedRes != nil, "hasVerifiedRelayTunnel replied for active pin")
            let rejRes = sync { session.recordGatewayRejection(relayPin, incident: 2, withReply: $0) }
            check(rejRes == true, "recordGatewayRejection accepted for active pin")
            let certRejRes = sync { session.gatewayCertificateRejected(relayPin, withReply: $0) }
            check(certRejRes != nil, "gatewayCertificateRejected replied for active pin")

            check(disconnect(session), "disconnect after xpc-matrix-coverage")
            assertReleased(scenario)
        case "unconfirmed-pf-still-holds-and-recovers":
            // §145.3: when PF rules are loaded while `pfctl -s info` stays
            // unreadable (PfStatus::Unknown), getNetworkHeld / getOwnProtectionHeld
            // MUST remain true (so the restore-direct button stays visible and
            // `status` never says direct), getSplitStatus MUST report
            // `"pfConfirmed":false` (so UI/CLI say "正在确认" rather than "已拦住"),
            // and calling disconnect while `-s info` is still failing MUST recover
            // direct within 5 s.
            let failInfo = root.appendingPathComponent("pfctl-fail-info")
            try? Data().write(to: failInfo)
            defer { try? FileManager.default.removeItem(at: failInfo) }
            check(sync { session.setDirectRuleText("full:direct.example", withReply: $0) } == true, "split rules set")
            check(connect(session) == true, "connect accepted")
            var lastSplitJSON = ""
            check(waitFor(10) {
                let held = sync { session.getNetworkHeld(withReply: $0) } == true
                let ownHeld = sync { session.getOwnProtectionHeld(withReply: $0) } == true
                let splitJSON = sync { session.getSplitStatus(withReply: $0) } ?? ""
                lastSplitJSON = splitJSON
                return held && ownHeld && splitJSON.contains("\"pfConfirmed\":false")
                    && splitJSON.contains("断线保护状态未确认")
            }, "unconfirmed PF hold stays visible in getNetworkHeld/getOwnProtectionHeld with pfConfirmed=false and pfError (last: \(lastSplitJSON))")
            let t0 = Date()
            check(disconnect(session), "disconnect replied while pfctl -s info still failing")
            let elapsed = Date().timeIntervalSince(t0)
            check(elapsed < 5.0, "disconnect recovered direct within 5 s (\(String(format: "%.3f", elapsed))s)")
            check(sync { session.getNetworkHeld(withReply: $0) } == false, "getNetworkHeld is false after disconnect")
            assertReleased(scenario)
        case "disconnect-stuck-engine-restores-and-unconfirmed-notice":
            // Review #2:
            // (a) When disconnect hits the bounded stop timeout while the child
            //     ignores SIGTERM, the fallback must kill the child AND restore
            //     route-ledger/DNS (not just clear stoppingEngine).
            // (b) When local network recovery cannot be confirmed (e.g. PF flush
            //     fails), disconnect must publish the unconfirmed notice instead
            //     of empty detail (clean "已断开").
            setenv("FAKE_PRECONNECT", "blocked", 1)
            defer { unsetenv("FAKE_PRECONNECT") }
            let marker = root.appendingPathComponent("preconnect.pid")
            let ledgerURL = root.appendingPathComponent("support/route-ledger")
            let boot = BootSession.id ?? ""
            let ledgerBody = "boot \(boot)\ntunnel {\"tunnel\":{\"name\":\"utun9\",\"index\":9,\"address\":\"10.9.0.2\"},\"physical\":null,\"gateway\":\"198.51.100.7\",\"gateway_owners\":[],\"dns_tunnels\":[]}\n"
            session.stopTimeout = 0.6
            check(connect(session) == true, "connect accepted")
            check(waitFor(5) { FileManager.default.fileExists(atPath: marker.path) }, "stuck child spawned")
            try? ledgerBody.write(to: ledgerURL, atomically: true, encoding: .utf8)
            check(CLIOrchestrator.localNetworkHeldLocked(), "seeded route-ledger marks local network held")
            let t0 = Date()
            check(disconnect(session), "disconnect replied")
            check(waitFor(4.0) { session.isIdle && !CLIOrchestrator.localNetworkHeldLocked() },
                  "timeout fallback killed child and restored route-ledger within bounded wait")
            let elapsed = Date().timeIntervalSince(t0)
            check(elapsed < 4.0, "timeout fallback finished promptly (\(String(format: "%.3f", elapsed))s)")
            if let text = try? String(contentsOf: marker, encoding: .utf8),
               let pid = Int32(text.trimmingCharacters(in: .whitespacesAndNewlines)) {
                check(kill(pid, 0) == -1 && errno == ESRCH, "stuck child killed on timeout fallback")
            }
            check(statusDetail(session) == "", "confirmed recovery publishes clean disconnect detail")

            // (b) Now inject PF flush failure while a hold is active and call disconnect:
            //     recovery cannot be confirmed, so detail must say unconfirmed (not "").
            let failFlush = root.appendingPathComponent("pfctl-fail-flush")
            writeOwnRecord(connected: false)
            NetworkGuard.shared.adoptAtStart()
            check(CLIOrchestrator.localNetworkHeldLocked(), "adopted hold present before failing disconnect")
            try? Data().write(to: failFlush)
            defer { try? FileManager.default.removeItem(at: failFlush) }
            check(disconnect(session), "disconnect replied under failing pfctl -F rules")
            check(CLIOrchestrator.localNetworkHeldLocked(), "hold remains active when pfctl -F rules fails")
            let unconfirmedDetail = statusDetail(session)
            check(unconfirmedDetail == "本地网络恢复未确认，可点「恢复网络」",
                  "unconfirmed recovery must publish warning detail, got: \(unconfirmedDetail)")
            // Clearing the fault and disconnecting again confirms recovery and clears detail.
            try? FileManager.default.removeItem(at: failFlush)
            check(disconnect(session), "retry disconnect replied after pfctl recovered")
            check(!CLIOrchestrator.localNetworkHeldLocked(), "hold cleared after retry disconnect")
            check(statusDetail(session) == "", "confirmed recovery clears detail, got: \(statusDetail(session))")
        case "drop-off-after-failed-cold-login-resets-deadline-recovery":
            // Review #8: after a cold-login preparation fails inside finishLoginDeadline
            // (clearing pendingLogin while leaving login_deadline_needs_recovery=true and
            // record=nil), turning drop protection off must reset login_deadline_needs_recovery
            // so a subsequent cold login can arm a preparation deadline again.
            let failLoad = root.appendingPathComponent("pfctl-fail-load")
            defer { try? FileManager.default.removeItem(at: failLoad) }
            let firewall = NetworkGuard.shared
            firewall.enableDropProtection()
            let h1 = firewall.newOwnHolder()
            let deadline1 = DispatchTime.now().uptimeNanoseconds + 2_500_000_000
            let ticket1 = firewall.armLoginDeadline(holder: h1, physical: "en0", port: 443, deadline: deadline1)
            check(ticket1 != 0, "initial cold-login armLoginDeadline succeeded (ticket=\(ticket1))")
            try? Data().write(to: failLoad)
            let finishErr = firewall.finishLoginDeadline(ticket1, gateways: ["198.51.100.7"])
            check(finishErr != nil, "finishLoginDeadline failed as injected (\(String(describing: finishErr)))")
            check(!firewall.isHoldingLocked, "no guard record persisted after failed load_before")
            try? FileManager.default.removeItem(at: failLoad)
            // Turn drop protection off with engine == nil and pendingLogin == nil.
            check(sync { session.setDropProtection(false, withReply: $0) } == true, "setDropProtection(false) replied")
            check(sync { session.setDropProtection(true, withReply: $0) } == true, "setDropProtection(true) replied")
            let h2 = firewall.newOwnHolder()
            let deadline2 = DispatchTime.now().uptimeNanoseconds + 2_500_000_000
            let ticket2 = firewall.armLoginDeadline(holder: h2, physical: "en0", port: 443, deadline: deadline2)
            check(ticket2 != 0, "cold-login armLoginDeadline succeeds again after drop-off reset (ticket=\(ticket2))")
            if ticket2 != 0 { firewall.cancelLoginDeadline(ticket2) }
            assertReleased(scenario)
        case "replace-stuck-engine-kills-child-before-new-start":
            // Review2-a #4 (DESIGN §30.3): when replacing a wedged engine whose
            // child ignores SIGTERM and runs a late disconnect script on SIGHUP,
            // startEngine's timeout fallback MUST finish killChild() BEFORE
            // starting the replacement engine so the late disconnect script
            // cannot clobber the new session's routes or DNS.
            setenv("FAKE_PRECONNECT", "blocked-late-disconnect", 1)
            setenv("FAKE_UP_SECONDS", "10", 1)
            defer { unsetenv("FAKE_PRECONNECT"); unsetenv("FAKE_UP_SECONDS") }
            let marker = root.appendingPathComponent("preconnect.pid")
            let newRoutes = root.appendingPathComponent("new-session-routes")
            let newDNS = root.appendingPathComponent("new-session-dns")
            let orderLog = root.appendingPathComponent("order.log")
            session.stopTimeout = 0.35
            check(connect(session) == true, "initial connect accepted")
            check(waitFor(5) { FileManager.default.fileExists(atPath: marker.path) }, "wedged child spawned")
            // Replace with a different server while the old child ignores SIGTERM.
            let replaced: Bool = sync { reply in
                session.connect(server: "https://vpn-b.example.test", group: "G", username: "u", password: "p") { reply($0) }
            } ?? false
            check(replaced, "replacement connect succeeded after wedged child was killed")
            check(waitFor(6) { status(session) == SessionDriverClient.State.connected.rawValue },
                  "replacement session reached connected")
            // Give any racing late disconnect script time to run if it hadn't finished before startEngineNow.
            usleep(600_000)
            let order = (try? String(contentsOf: orderLog, encoding: .utf8)) ?? ""
            let events = order.split(separator: "\n").map(String.init)
            check(events == ["late-disconnect", "new-connect"],
                  "old child's late disconnect must finish BEFORE new session connects (events=\(events))")
            check(FileManager.default.fileExists(atPath: newRoutes.path)
                  && FileManager.default.fileExists(atPath: newDNS.path),
                  "old child's late disconnect must not clobber new session routes/DNS")
            if let text = try? String(contentsOf: marker, encoding: .utf8),
               let oldPid = Int32(text.trimmingCharacters(in: .whitespacesAndNewlines)) {
                check(kill(oldPid, 0) == -1 && errno == ESRCH, "wedged old child was terminated")
            }
            check(disconnect(session), "cleanup disconnect")
            check(waitFor(5) { status(session) == SessionDriverClient.State.disconnected.rawValue }, "disconnected cleanly")
            assertReleased(scenario)
        case "drop-on-mid-connect-no-relay-starts-new-engine":
            // Round-2 review R2-8A: without client cert (relay == nil), turning drop
            // protection ON while an unprotected connect is in flight calls
            // startLoginHolder() (which supersedes the old engine and arms pre-login PF).
            // The subsequent connect() with identical server/group/user/password MUST
            // start a new engine rather than returning early on activeParameters == parameters;
            // otherwise the superseded old engine cannot install connected PF rules and the
            // user stays permanently wedged behind pre-login blocking PF.
            let server = "vpn.example.test"
            let support = CLIOrchestrator.defaultSupportDir
            try! FileManager.default.createDirectory(at: support, withIntermediateDirectories: true)
            try! FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: support.path)
            check(LoginGatewayCache.rememberConnected(in: support, target: GatewayAddress(server)!, peer: "198.51.100.7"),
                  "gateway cached")
            check(sync { session.setDropProtection(false, withReply: $0) } == true, "drop protection off initially")
            setenv("FAKE_CONNECT_DELAY", "2", 1)
            defer { unsetenv("FAKE_CONNECT_DELAY") }
            check(connect(session) == true, "unprotected connect started")
            check(waitFor(3) { let st = status(session); return st != 0 && st != 4 }, "initial engine in flight")
            let prepOk: Bool? = sync { reply in
                session.beginProtectedLogin(server, candidate: "198.51.100.7") { ok, _, _ in reply(ok) }
            }
            check(prepOk == true, "protected login superseded old engine and armed pre-login PF")
            let loginHolder = NetworkGuard.shared.holderLocked
            check(!lastRules().contains("utun99"), "pre-login PF blocks tunnel before new engine connects")
            unsetenv("FAKE_CONNECT_DELAY")
            check(connect(session) == true, "protected connect with same credentials accepted")
            check(waitFor(10) {
                status(session) == SessionDriverClient.State.connected.rawValue
                    && lastRules().contains("utun99")
                    && NetworkGuard.shared.holderLocked != loginHolder
            }, "new engine must replace pre-login PF with connected tunnel rules (holder=\(NetworkGuard.shared.holderLocked ?? "nil"), loginHolder=\(loginHolder ?? "nil"))")
            check(disconnect(session), "disconnect replied")
            _ = waitFor(15) {
                (sync { reply in session.getSessionInfo { reason, _ in reply(reason) } } ?? 0) == 1
            }
            assertReleased(scenario)
        case "drop-off-on-with-egress-keeps-session-cookie":
            // Round-2 review R2-8B: toggling egress / drop protection while an
            // outgoing engine is still in stoppingEngine (engine == nil,
            // activeParameters == nil) must NOT treat a same-login connect as a
            // different login and wipe session.json.
            let server = "vpn.example.test"
            let support = CLIOrchestrator.defaultSupportDir
            try! FileManager.default.createDirectory(at: support, withIntermediateDirectories: true)
            try! FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: support.path)
            check(LoginGatewayCache.rememberConnected(in: support, target: GatewayAddress(server)!, peer: "198.51.100.7"),
                  "gateway cached")
            let group = EgressProtection.Group(id: 1, name: "Fixture", enabled: true, sites: ["site.example"], expect: ["ZZ"])
            let egressJSON = String(decoding: try! JSONEncoder().encode(EgressProtection(enabled: true, groups: [group])), as: UTF8.self)
            setenv("FAKE_STOP_DELAY", "2", 1)
            defer { unsetenv("FAKE_STOP_DELAY") }
            check(sync { session.setDropProtection(true, withReply: $0) } == true, "drop protection on")
            check(connect(session) == true, "initial connect accepted")
            check(waitFor(10) { status(session) == SessionDriverClient.State.connected.rawValue }, "tunnel up")
            let cookieURL = CookieStore.defaultFileURL
            let seed = "{\"gateway\":\"\(server)\",\"cookie\":\"webvpn=KEEPME\"}\n"
            try! seed.write(to: cookieURL, atomically: true, encoding: .utf8)
            // Enabling egress triggers restartForEgressChange() -> moves engine to
            // stoppingEngine (winding down for FAKE_STOP_DELAY=2s) and clears engine/activeParameters.
            check(sync { session.setEgressProtection(egressJSON, withReply: $0) } == true, "egress on starts handover")
            // Rapidly toggle drop protection off->on and reconnect with the SAME login
            // while stoppingEngine is still winding down.
            check(sync { session.setDropProtection(false, withReply: $0) } == true, "drop protection off")
            check(sync { session.setDropProtection(true, withReply: $0) } == true, "drop protection on again")
            let prepOk: Bool? = sync { reply in
                session.beginProtectedLogin(server, candidate: "198.51.100.7") { ok, _, _ in reply(ok) }
            }
            check(prepOk == true, "protected login prepared")
            check(connect(session) == true, "same-login reconnect accepted while stoppingEngine active")
            let kept = (try? String(contentsOf: cookieURL, encoding: .utf8))?.contains("KEEPME") == true
            check(kept, "session.json cookie must NOT be wiped on same-login rapid toggle")
            check(waitFor(10) { status(session) == SessionDriverClient.State.connected.rawValue }, "reconnected after rapid toggle")
            check(disconnect(session), "disconnect replied")
            _ = waitFor(15) {
                (sync { reply in session.getSessionInfo { reason, _ in reply(reason) } } ?? 0) == 1
            }
            assertReleased(scenario)
        case "disconnect-reconnect-stuck-engine-restores-routes-keeping-guard":
            // R2-9A (DESIGN §156): disconnect followed by reconnect within stopTimeout
            // while the old engine is wedged (ignores SIGTERM): must kill old child ->
            // restore leftover routes/DNS (route-ledger) -> start new engine, while
            // keeping PF (drop protection) armed throughout.
            let ledgerURL = root.appendingPathComponent("support/route-ledger")
            let boot = BootSession.id ?? ""
            let ledgerBody = "boot \(boot)\ntunnel {\"tunnel\":{\"name\":\"utun9\",\"index\":9,\"address\":\"10.9.0.2\"},\"physical\":null,\"gateway\":\"198.51.100.7\",\"gateway_owners\":[],\"dns_tunnels\":[]}\n"
            setenv("FAKE_PRECONNECT", "blocked-late-disconnect", 1)
            setenv("FAKE_CHECK_NO_LEDGER_ON_SECOND", ledgerURL.path, 1)
            setenv("FAKE_UP_SECONDS", "10", 1)
            defer {
                unsetenv("FAKE_PRECONNECT")
                unsetenv("FAKE_CHECK_NO_LEDGER_ON_SECOND")
                unsetenv("FAKE_UP_SECONDS")
            }
            let marker = root.appendingPathComponent("preconnect.pid")
            let ledgerCheckLog = root.appendingPathComponent("ledger-at-start.log")
            let orderLog = root.appendingPathComponent("order.log")
            let newRoutes = root.appendingPathComponent("new-session-routes")
            let newDNS = root.appendingPathComponent("new-session-dns")
            session.stopTimeout = 0.25
            check(connect(session) == true, "initial connect accepted")
            check(waitFor(5) { FileManager.default.fileExists(atPath: marker.path) }, "wedged child spawned")
            try? ledgerBody.write(to: ledgerURL, atomically: true, encoding: .utf8)
            check(FileManager.default.fileExists(atPath: ledgerURL.path), "seeded stale route-ledger")
            // Disconnect while child is wedged, then immediately reconnect with drop protection armed.
            check(disconnect(session), "disconnect replied")
            usleep(40_000)
            let prepared: Bool? = sync { reply in
                session.beginProtectedLogin("vpn.example.test", candidate: "198.51.100.7") { ok, _, _ in reply(ok) }
            }
            check(prepared == true, "beginProtectedLogin armed pre-login PF before reconnect")
            check(NetworkGuard.shared.isHoldingLocked, "PF hold is active before reconnect")
            let pfLogBefore = (try? String(contentsOf: root.appendingPathComponent("pfctl.log"), encoding: .utf8)) ?? ""
            let flushBefore = pfLogBefore.components(separatedBy: "-F rules").count - 1
            check(connect(session) == true, "reconnect accepted after wedged engine forced stop")
            check(waitFor(6) { status(session) == SessionDriverClient.State.connected.rawValue },
                  "reconnected session reached connected")
            usleep(500_000)
            let pfLogAfter = (try? String(contentsOf: root.appendingPathComponent("pfctl.log"), encoding: .utf8)) ?? ""
            let flushAfter = pfLogAfter.components(separatedBy: "-F rules").count - 1
            check(flushAfter == flushBefore,
                  "PF must NEVER be flushed (-F rules) during abandoned-engine route restore (before=\(flushBefore), after=\(flushAfter))")
            let ledgerAtStart = ((try? String(contentsOf: ledgerCheckLog, encoding: .utf8)) ?? "")
                .trimmingCharacters(in: .whitespacesAndNewlines)
            check(ledgerAtStart == "ledger-clean",
                  "stale route-ledger must be restored BEFORE new openconnect starts (got: \(ledgerAtStart))")
            let order = (try? String(contentsOf: orderLog, encoding: .utf8)) ?? ""
            let events = order.split(separator: "\n").map(String.init)
            check(events == ["late-disconnect", "new-connect"],
                  "old wedged child must finish exiting BEFORE new session connects (events=\(events))")
            check(FileManager.default.fileExists(atPath: newRoutes.path)
                  && FileManager.default.fileExists(atPath: newDNS.path),
                  "late disconnect must not clobber new session routes/DNS")
            check(disconnect(session), "cleanup disconnect")
            check(waitFor(5) { status(session) == SessionDriverClient.State.disconnected.rawValue }, "disconnected cleanly")
            assertReleased(scenario)
        case "disconnect-pushes-disconnecting-immediately":
            // R2-9C (DESIGN §156): while disconnect is winding down openconnect (0-5 s),
            // Helper MUST immediately publish state=0 detail="正在断开…" (instead of
            // staying at state=4 "connected") while keeping reasonCode=0 until
            // openconnect finishes exiting, then publish clean "" with reasonCode=1.
            setenv("FAKE_STOP_DELAY", "1.5", 1)
            setenv("FAKE_UP_SECONDS", "15", 1)
            defer { unsetenv("FAKE_STOP_DELAY"); unsetenv("FAKE_UP_SECONDS") }
            check(connect(session) == true, "initial connect accepted")
            check(waitFor(5) { status(session) == SessionDriverClient.State.connected.rawValue }, "connected")
            check(disconnect(session), "disconnect replied immediately")
            let stDuring = status(session)
            let detailDuring = statusDetail(session)
            let reasonDuring: Int = sync { reply in session.getSessionInfo { reason, _ in reply(reason) } } ?? -1
            check(stDuring == SessionDriverClient.State.disconnected.rawValue && detailDuring == "正在断开…",
                  "during 0-5 s teardown status must immediately be (0, 正在断开…), got (\(stDuring), \(detailDuring))")
            check(reasonDuring == 0,
                  "during 0-5 s teardown reasonCode must stay 0 so logout grace waits (got \(reasonDuring))")
            check(waitFor(5) {
                status(session) == SessionDriverClient.State.disconnected.rawValue
                    && statusDetail(session) == ""
                    && (sync { reply in session.getSessionInfo { reason, _ in reply(reason) } } ?? 0) == 1
            }, "after teardown finishes status clears detail and sets reasonCode=1")
            assertReleased(scenario)
        case "double-disconnect-during-kill-restores-and-notifies":
            // R3-2 (DESIGN §156): disconnect #1 hits timeout and enters blocking killChild();
            // disconnect #2 arrives while killChild() is in flight -> MUST still restore
            // route-ledger, publish clean ManualStop (reasonCode=1), and become idle.
            setenv("FAKE_PRECONNECT", "blocked-slow-hup", 1)
            defer { unsetenv("FAKE_PRECONNECT") }
            let marker = root.appendingPathComponent("preconnect.pid")
            let ledgerURL = root.appendingPathComponent("support/route-ledger")
            let boot = BootSession.id ?? ""
            let ledgerBody = "boot \(boot)\ntunnel {\"tunnel\":{\"name\":\"utun9\",\"index\":9,\"address\":\"10.9.0.2\"},\"physical\":null,\"gateway\":\"198.51.100.7\",\"gateway_owners\":[],\"dns_tunnels\":[]}\n"
            session.stopTimeout = 0.25
            check(connect(session) == true, "initial connect accepted")
            check(waitFor(5) { FileManager.default.fileExists(atPath: marker.path) }, "wedged child spawned")
            try? ledgerBody.write(to: ledgerURL, atomically: true, encoding: .utf8)
            check(disconnect(session), "disconnect #1 replied")
            // Wait past stopTimeout (0.25s) while killChild() is still waiting in HUP's 0.5s sleep.
            usleep(380_000)
            check(disconnect(session), "disconnect #2 replied while killChild in flight")
            check(waitFor(5) {
                session.isIdle
                    && !CLIOrchestrator.localNetworkHeldLocked()
                    && statusDetail(session) == ""
                    && (sync { reply in session.getSessionInfo { reason, _ in reply(reason) } } ?? 0) == 1
            }, "double disconnect during killChild still restores routes, clears detail, sets reason=1, and becomes idle")
            assertReleased(scenario)
        case "replace-timeout-kill-then-disconnect-completes":
            // R3-1a (DESIGN §156): replacement connect hits stopTimeout and enters blocking
            // killChild(); user clicks disconnect while killChild() is in flight ->
            // pending replacement connect gets exactly one reply (false), routes are
            // restored, ManualStop is published, and daemon becomes idle.
            setenv("FAKE_PRECONNECT", "blocked-slow-hup", 1)
            defer { unsetenv("FAKE_PRECONNECT") }
            let marker = root.appendingPathComponent("preconnect.pid")
            let ledgerURL = root.appendingPathComponent("support/route-ledger")
            let boot = BootSession.id ?? ""
            let ledgerBody = "boot \(boot)\ntunnel {\"tunnel\":{\"name\":\"utun9\",\"index\":9,\"address\":\"10.9.0.2\"},\"physical\":null,\"gateway\":\"198.51.100.7\",\"gateway_owners\":[],\"dns_tunnels\":[]}\n"
            session.stopTimeout = 0.25
            check(connect(session) == true, "initial connect accepted")
            check(waitFor(5) { FileManager.default.fileExists(atPath: marker.path) }, "wedged child spawned")
            try? ledgerBody.write(to: ledgerURL, atomically: true, encoding: .utf8)
            var replaceReplyCount = 0
            var replaceReplyValue: Bool?
            let replyLock = NSLock()
            session.connect(server: "https://vpn-b.example.test", group: "G", username: "u", password: "p") { ok in
                replyLock.lock()
                replaceReplyCount += 1
                replaceReplyValue = ok
                replyLock.unlock()
            }
            // Wait past stopTimeout (0.25s) while killChild() is still waiting in HUP's 0.5s sleep.
            usleep(380_000)
            check(disconnect(session), "disconnect replied while replacement killChild in flight")
            check(waitFor(5) {
                session.isIdle
                    && !CLIOrchestrator.localNetworkHeldLocked()
                    && statusDetail(session) == ""
                    && (sync { reply in session.getSessionInfo { reason, _ in reply(reason) } } ?? 0) == 1
            }, "disconnect during replacement killChild restores routes, publishes ManualStop, and becomes idle")
            replyLock.lock()
            let cnt = replaceReplyCount
            let val = replaceReplyValue
            replyLock.unlock()
            check(cnt == 1 && val == false, "superseded replacement connect replied exactly once with false (count=\(cnt), val=\(String(describing: val)))")
            assertReleased(scenario)
        case "r2-6a-approval-toggle":
            // R2-6A (DESIGN §156): turning egress OFF or drop protection OFF while
            // waiting for phone approval MUST NOT kill the waiting login or resend
            // the password; once approved, cookie-based restart switches tunnel mode.
            let credLog = root.appendingPathComponent("creds.log")
            let gateFile = root.appendingPathComponent("approve.gate")
            let stubGate = root.appendingPathComponent("gate")
            try! "#!/bin/sh\n[ \"${reason:-}\" = connect ] && echo \"AC_HOOK connect tun=utun99 gw=198.51.100.7\"\nexit 0\n".write(to: stubGate, atomically: true, encoding: .utf8)
            try! FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: stubGate.path)
            CLIOrchestrator.approvalQuietSeconds = 0.25
            setenv("FAKE_CREDENTIAL_LOG", credLog.path, 1)
            setenv("FAKE_APPROVAL_GATE_FILE", gateFile.path, 1)
            setenv("FAKE_UP_SECONDS", "30", 1)
            defer {
                unsetenv("FAKE_CREDENTIAL_LOG")
                unsetenv("FAKE_APPROVAL_GATE_FILE")
                unsetenv("FAKE_UP_SECONDS")
            }
            let group = EgressProtection.Group(id: 1, name: "Fixture", enabled: true, sites: ["site.example"], expect: ["ZZ"])
            let egressOn = String(decoding: try! JSONEncoder().encode(EgressProtection(enabled: true, groups: [group])), as: UTF8.self)
            let egressOff = String(decoding: try! JSONEncoder().encode(EgressProtection(enabled: false, groups: [group])), as: UTF8.self)
            func credCounts() -> (pw: Int, cookie: Int) {
                let text = (try? String(contentsOf: credLog, encoding: .utf8)) ?? ""
                let lines = text.split(separator: "\n")
                let pw = lines.filter { $0.hasPrefix("0|") }.count
                let ck = lines.filter { $0.hasPrefix("1|") }.count
                return (pw, ck)
            }
            // Subcase A: egress OFF while awaitingApproval (drop protection stays ON).
            check(sync { session.setDropProtection(true, withReply: $0) } == true, "A: drop on")
            check(sync { session.setEgressProtection(egressOn, withReply: $0) } == true, "A: egress on")
            check(connect(session) == true, "A: connect accepted")
            check(waitFor(5) { status(session) == SessionDriverClient.State.awaitingApproval.rawValue }, "A: reached awaitingApproval")
            check(credCounts().pw == 1 && credCounts().cookie == 0, "A: single password send before toggle")
            check(sync { session.setEgressProtection(egressOff, withReply: $0) } == true, "A: egress off during approval")
            usleep(400_000)
            check(credCounts().pw == 1, "A: turning egress off during approval must NOT resend password (got \(credCounts()))")
            check(status(session) == SessionDriverClient.State.awaitingApproval.rawValue, "A: stays in awaitingApproval")
            try? Data().write(to: gateFile)
            check(waitFor(8) {
                status(session) == SessionDriverClient.State.connected.rawValue && credCounts().cookie >= 1
            }, "A: after approval restarts seamlessly with saved cookie and connects (creds=\(credCounts()))")
            check(credCounts().pw == 1, "A: total password sends remained 1 (creds=\(credCounts()))")
            check(disconnect(session), "A: cleanup disconnect")
            check(waitFor(5) { session.isIdle }, "A: idle after cleanup")

            // Subcase B: drop protection OFF while awaitingApproval (with egress ON).
            try? FileManager.default.removeItem(at: credLog)
            try? FileManager.default.removeItem(at: gateFile)
            CookieStore(fileURL: CookieStore.defaultFileURL).clear()
            check(sync { session.setDropProtection(true, withReply: $0) } == true, "B: drop on")
            check(sync { session.setEgressProtection(egressOn, withReply: $0) } == true, "B: egress on")
            check(connect(session) == true, "B: connect accepted")
            check(waitFor(5) { status(session) == SessionDriverClient.State.awaitingApproval.rawValue }, "B: reached awaitingApproval")
            check(sync { session.setDropProtection(false, withReply: $0) } == true, "B: drop off during approval")
            check(!NetworkGuard.shared.isHoldingLocked, "B: PF released immediately when drop protection turned off")
            usleep(400_000)
            check(credCounts().pw == 1, "B: turning drop off during approval must NOT resend password (got \(credCounts()))")
            try? Data().write(to: gateFile)
            check(waitFor(8) {
                status(session) == SessionDriverClient.State.connected.rawValue && credCounts().cookie >= 1
            }, "B: after approval restarts with saved cookie and connects (creds=\(credCounts()))")
            check(credCounts().pw == 1, "B: total password sends remained 1 (creds=\(credCounts()))")
            check(!NetworkGuard.shared.isHoldingLocked, "B: PF stays off after deferred restart")
            check(disconnect(session), "B: cleanup disconnect")
            check(waitFor(5) { session.isIdle }, "B: idle after cleanup")
            assertReleased(scenario)
        case "drop-off-right-after-egress-on-still-connects":
            // CHAOS-01 seed=20270201 (DESIGN §171): connected, exit protection on,
            // then drop protection off while the new engine is still starting. It
            // stayed on "正在连接" for good; and nothing may close the network again.
            let stubGate = root.appendingPathComponent("gate")
            try! "#!/bin/sh\n[ \"${reason:-}\" = connect ] && echo \"AC_HOOK connect tun=utun99 gw=198.51.100.7\"\nexit 0\n".write(to: stubGate, atomically: true, encoding: .utf8)
            chmod(stubGate.path, 0o755)
            let group = EgressProtection.Group(id: 1, name: "Fixture", enabled: true, sites: ["site.example"], expect: ["ZZ"])
            let egressOn = String(decoding: try! JSONEncoder().encode(EgressProtection(enabled: true, groups: [group])), as: UTF8.self)
            let connected = SessionDriverClient.State.connected.rawValue
            check(sync { session.setDropProtection(true, withReply: $0) } == true, "drop on")
            check(connect(session) == true, "connect accepted")
            check(waitFor(10) { status(session) == connected && NetworkGuard.shared.isHoldingLocked }, "connected and protected")
            let first = session.queue.sync { session.handoverState.activeEngine }
            // The new engine's first attempt fails, so it is still starting for a while.
            setenv("FAKE_PRECONNECT", "refused", 1)
            check(sync { session.setEgressProtection(egressOn, withReply: $0) } == true, "egress on")
            check(waitFor(5) { session.queue.sync { session.handoverState.activeEngine.map { $0 != first } ?? false } }, "new engine is starting")
            check(status(session) != connected, "not connected yet")
            check(sync { session.setDropProtection(false, withReply: $0) } == true, "drop off")
            check(!NetworkGuard.shared.isHoldingLocked, "network released at once")
            let loadsAtDropOff = loads()
            unsetenv("FAKE_PRECONNECT")
            var closedAgain = false
            check(waitFor(15) {
                closedAgain = closedAgain || NetworkGuard.shared.isHoldingLocked
                return status(session) == connected
            }, "the engine that was kept goes on and connects")
            _ = sync { (reply: @escaping (Bool) -> Void) in session.updateAllowNetworks(["192.0.2.0/24"], withReply: reply) }
            _ = waitFor(2) {
                closedAgain = closedAgain || NetworkGuard.shared.isHoldingLocked
                return false
            }
            check(!closedAgain && loads() == loadsAtDropOff, "nothing late closes the network again (\(loads() - loadsAtDropOff) loads)")
            check(sync { session.setDropProtection(true, withReply: $0) } == true, "drop on again")
            check(waitFor(5) { NetworkGuard.shared.isHoldingLocked && loads() > loadsAtDropOff }, "protected again when asked")
            check(disconnect(session), "disconnect replied")
            check(waitFor(8) { session.isIdle }, "idle")
            assertReleased(scenario)
        case "sigterm-during-disconnecting-releases-cleanly":
            // Parent #3 (DESIGN §156): daemon receives SIGTERM (shutdown(releaseNetwork: true))
            // during the 0-5 s disconnecting teardown window; must stop cleanly and leave
            // zero held state.
            setenv("FAKE_STOP_DELAY", "1.5", 1)
            setenv("FAKE_UP_SECONDS", "15", 1)
            defer { unsetenv("FAKE_STOP_DELAY"); unsetenv("FAKE_UP_SECONDS") }
            check(connect(session) == true, "connect accepted")
            check(waitFor(5) { status(session) == SessionDriverClient.State.connected.rawValue }, "connected")
            check(disconnect(session), "disconnect replied")
            check(statusDetail(session) == "正在断开…", "entered disconnecting teardown state")
            session.shutdown(releaseNetwork: true)
            check(session.isIdle, "idle immediately after SIGTERM shutdown")
            assertReleased(scenario)
        case "sigterm-update-leftover-active", "sigterm-update-leftover-handover", "sigterm-update-leftover-disconnect":
            // R4-B4 (DESIGN §156.4): an openconnect still alive when the updating
            // service sweeps its children must keep its session (SIGHUP) unless
            // the user had asked to disconnect (SIGTERM logs off).
            setenv("FAKE_HUP_DELAY", "0.5", 1)
            setenv("FAKE_STOP_DELAY", "0.5", 1)
            setenv("FAKE_UP_SECONDS", "30", 1)
            defer { unsetenv("FAKE_HUP_DELAY"); unsetenv("FAKE_STOP_DELAY"); unsetenv("FAKE_UP_SECONDS") }
            let daemon = HelperDaemon()
            let own = daemon.session
            let handover = scenario.hasSuffix("handover")
            let group = EgressProtection.Group(id: 1, name: "Fixture", enabled: true, sites: ["site.example"], expect: ["ZZ"])
            func egress(_ on: Bool) -> String {
                String(decoding: try! JSONEncoder().encode(EgressProtection(enabled: on, groups: [group])), as: UTF8.self)
            }
            check(sync { own.setDropProtection(true, withReply: $0) } == true, "drop on")
            if handover {
                let stubGate = root.appendingPathComponent("gate")
                try! "#!/bin/sh\n[ \"${reason:-}\" = connect ] && echo \"AC_HOOK connect tun=utun99 gw=198.51.100.7\"\nexit 0\n".write(to: stubGate, atomically: true, encoding: .utf8)
                chmod(stubGate.path, 0o755)
                check(sync { own.setEgressProtection(egress(true), withReply: $0) } == true, "egress on")
            }
            check(connect(own) == true, "connect accepted")
            check(waitFor(10) { status(own) == SessionDriverClient.State.connected.rawValue }, "connected")
            // The survivor: a second child of this service with openconnect's own arguments.
            let dir = root.appendingPathComponent("survivor")
            try! FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            let program = dir.appendingPathComponent("openconnect"), signals = dir.appendingPathComponent("signals")
            try! """
            #!/bin/sh
            trap 'echo HUP >> "\(signals.path)"; exit 129' HUP
            trap 'echo TERM >> "\(signals.path)"; exit 143' TERM
            : > "\(signals.path)"
            while :; do sleep 0.05; done
            """.write(to: program, atomically: true, encoding: .utf8)
            chmod(program.path, 0o755)
            let survivor = Process()
            survivor.executableURL = program
            survivor.arguments = [HelperDaemon.leftoverMarkers[0].1]
            survivor.standardOutput = FileHandle.nullDevice
            survivor.standardError = FileHandle.nullDevice
            try! survivor.run()
            check(waitFor(5) { FileManager.default.fileExists(atPath: signals.path) }, "survivor running")
            if handover {
                check(sync { own.setEgressProtection(egress(false), withReply: $0) } == true, "egress off starts a same-login handover")
            } else if scenario.hasSuffix("disconnect") {
                check(disconnect(own), "disconnect replied")
            }
            daemon.shutdown(releaseNetwork: false)
            let got = ((try? String(contentsOf: signals, encoding: .utf8)) ?? "").split(separator: "\n").map(String.init)
            let expected = scenario.hasSuffix("disconnect") ? "TERM" : "HUP"
            check(got == [expected], "survivor got \(expected) only (\(got))")
            check(!ProcessSweep.isAlive(survivor.processIdentifier), "survivor ended before the service exits")
            NetworkGuard.shared.release(holder: nil, reason: NetworkGuard.Reason.user)
        case "service-stop-forgets-passwords":
            // R4-C2 (DESIGN §153.5): openconnect's raw output is a test-harness
            // aid only, and a stopping service keeps no password in memory.
            let asked = ["ALWAYSCONNECT_DEBUG_CHILD_OUTPUT": "1"]
            check(!HelperSession.logsChildOutput(testing: false, environment: asked), "the installed service ignores the variable")
            check(HelperSession.logsChildOutput(testing: true, environment: asked), "the harness honours it")
            check(!HelperSession.logsChildOutput(testing: true, environment: [:]), "off unless asked")
            check(connect(session) == true, "connect accepted")
            check(waitFor(10) { status(session) == SessionDriverClient.State.connected.rawValue }, "connected")
            let raw = (try? String(contentsOf: root.appendingPathComponent("stderr.log"), encoding: .utf8)) ?? ""
            check(!raw.contains("CHILD out:"), "no raw openconnect output without the variable")
            let engines: [CLIOrchestrator] = session.queue.sync {
                check(session.enginePasswords.values.contains { !$0.isEmpty }, "a running engine has its password")
                session.pendingConnectPasswords[999] = "waiting"
                session.lastHandoverPassword = "handover"
                session.stepHandover(["type": "shutdown", "releaseNetwork": false])
                check(session.enginePasswords.isEmpty, "engine passwords forgotten")
                check(session.pendingConnectPasswords.isEmpty, "waiting passwords forgotten")
                check(session.lastHandoverPassword == nil, "handover password forgotten")
                return Array(session.enginesById.values)
            }
            engines.forEach { $0.killChild() }
            NetworkGuard.shared.release(holder: nil, reason: NetworkGuard.Reason.user)
        case "sh1-handover-disconnect":
            // SH-1 (DESIGN §156): turning egress off starts a same-login handover
            // (SIGHUP, keep_session=true). If user clicks Disconnect before the old
            // engine finishes exiting, session.json MUST be removed from disk and
            // must not be written back while exiting.
            setenv("FAKE_HUP_DELAY", "1.0", 1)
            setenv("FAKE_UP_SECONDS", "15", 1)
            defer { unsetenv("FAKE_HUP_DELAY"); unsetenv("FAKE_UP_SECONDS") }
            let stubGate = root.appendingPathComponent("gate")
            try! "#!/bin/sh\n[ \"${reason:-}\" = connect ] && echo \"AC_HOOK connect tun=utun99 gw=198.51.100.7\"\nexit 0\n".write(to: stubGate, atomically: true, encoding: .utf8)
            try! FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: stubGate.path)
            let group = EgressProtection.Group(id: 1, name: "Fixture", enabled: true, sites: ["site.example"], expect: ["ZZ"])
            let egressOn = String(decoding: try! JSONEncoder().encode(EgressProtection(enabled: true, groups: [group])), as: UTF8.self)
            let egressOff = String(decoding: try! JSONEncoder().encode(EgressProtection(enabled: false, groups: [group])), as: UTF8.self)
            check(sync { session.setDropProtection(true, withReply: $0) } == true, "drop on")
            check(sync { session.setEgressProtection(egressOn, withReply: $0) } == true, "egress on")
            check(connect(session) == true, "connect accepted")
            check(waitFor(5) { status(session) == SessionDriverClient.State.connected.rawValue }, "connected")
            let cookieURL = CookieStore.defaultFileURL
            try! "{\"gateway\":\"vpn.example.test\",\"cookie\":\"webvpn=SH1SECRET\"}\n".write(to: cookieURL, atomically: true, encoding: .utf8)
            check(FileManager.default.fileExists(atPath: cookieURL.path), "session.json exists before handover")
            // Start same-login handover (keep_session=true, HUP delayed 1s), then Disconnect immediately.
            check(sync { session.setEgressProtection(egressOff, withReply: $0) } == true, "egress off starts handover")
            usleep(100_000)
            check(disconnect(session), "disconnect replied during handover")
            check(waitFor(5) { session.isIdle }, "idle after disconnect")
            check(!FileManager.default.fileExists(atPath: cookieURL.path),
                  "SH-1: session.json MUST be removed on disconnect during same-login handover")
            assertReleased(scenario)
        case "sh3-start-fail-proxy":
            // SH-3 (DESIGN §156): when proxy-only is running and connect stops it
            // via handover, a synchronous StartEngineFailed must reconcile proxy-only
            // back to running (when no PF hold blocks it).
            let proxyRules = "proxy:1:socks5://127.0.0.1:1080\nfull:proxy.example -> proxy:1"
            check(sync { session.setDirectRuleText(proxyRules, withReply: $0) } == true, "proxy rules set")
            check(sync { session.setDropProtection(false, withReply: $0) } == true, "drop off")
            let started: Bool? = sync { reply in session.setProxyOnly(true) { running, _ in reply(running) } }
            check(started == true, "proxy-only running before connect")
            func proxyRunning() -> Bool {
                let text: String? = sync { reply in session.getSplitStatus(withReply: reply) }
                return text?.contains("\"proxyOnly\":true") == true
            }
            let failedReconciled: Bool = session.queue.sync {
                let actions = session.stepHandover([
                    "type": "connect", "req": UInt64(1000),
                    "server": "vpn.example.test", "group": "", "username": "u",
                    "passwordTag": session.passwordTag(for: "p"),
                    "relayGatewayIp": "", "relayServerPin": "",
                ])
                guard let id = actions.compactMap({ $0.type == "startNewEngine" ? $0.engine : nil }).first else {
                    return false
                }
                if let eng = session.enginesById.removeValue(forKey: id) { eng.killChild() }
                let failActions = session.stepHandover(["type": "startEngineFailed", "engine": id])
                return failActions.contains { $0.type == "reconcileProxyOnly" }
            }
            check(failedReconciled, "SH-3: StartEngineFailed emitted reconcileProxyOnly")
            check(waitFor(3) { proxyRunning() }, "SH-3: proxy-only restarted after StartEngineFailed")
            _ = sync { reply in session.setProxyOnly(false) { running, _ in reply(running) } }
            assertReleased(scenario)
        case "handover-reentrant-order":
            // Review #1/#2/#4:
            // (1) Re-entrant stepHandover (missing engine in StopEngine synchronously
            //     enqueuing engineStopped) MUST queue FIFO and run AFTER outer actions
            //     finish, so ManualStop runs after Disconnecting and UI is not left on "正在断开…".
            // (2) Malformed connect event rejected by Rust MUST reply false and clear pending password.
            // (4) lastHandoverPassword MUST be cleared on ManualStop, StoppedHolding, and Shutdown.
            setenv("FAKE_UP_SECONDS", "60", 1)
            defer { unsetenv("FAKE_UP_SECONDS") }
            check(connect(session) == true, "connect accepted")
            check(waitFor(5) { status(session) == SessionDriverClient.State.connected.rawValue }, "connected")
            session.queue.sync {
                if let activeId = session.handoverState.activeEngine,
                   let eng = session.enginesById.removeValue(forKey: activeId) {
                    eng.killChild()
                }
                session.lastHandoverPassword = "stale-handover-secret"
            }
            check(disconnect(session), "disconnect replied")
            check(status(session) == SessionDriverClient.State.disconnected.rawValue, "state is disconnected")
            check(statusDetail(session).isEmpty,
                  "re-entrant engineStopped ran AFTER Disconnecting (detail='\(statusDetail(session))')")
            check(session.isIdle, "session idle after re-entrant stop")
            let pwAfterManualStop: String? = session.queue.sync { session.lastHandoverPassword }
            check(pwAfterManualStop == nil, "lastHandoverPassword cleared on ManualStop")

            // (4b) StoppedHolding and Shutdown also clear lastHandoverPassword.
            let pwAfterHolding: String? = session.queue.sync {
                session.lastHandoverPassword = "holding-secret"
                session.publishStoppedHolding()
                return session.lastHandoverPassword
            }
            check(pwAfterHolding == nil, "lastHandoverPassword cleared on StoppedHolding")

            // (2) Rejected connect event replies false and clears pendingConnectPasswords.
            var fallbackReply: Bool?
            let fallbackPendingCleared: Bool = session.queue.sync {
                let badReq: UInt64 = 99_999
                session.connectReplies[badReq] = { ok in fallbackReply = ok }
                session.pendingConnectPasswords[badReq] = "never-leave-this"
                session.stepHandover(["type": "connect", "req": badReq])
                return session.pendingConnectPasswords[badReq] == nil
                    && session.connectReplies[badReq] == nil
            }
            check(fallbackReply == false, "malformed connect event replied false")
            check(fallbackPendingCleared, "malformed connect event cleared pending password and reply")
            assertReleased(scenario)
        case "owner-gone-during-connect-handover-arms-grace":
            // Review #3 & #5:
            // (3) Connect during stopping (Case 2) immediately publishes ConnectingRestart
            //     so UI does not remain on "正在断开…".
            // (5) Even with dropProtection=false, an App crash while stopping with
            //     Connect intent MUST count as sessionActive so grace period arms and
            //     ends the newly spawned orphan engine after grace expires.
            setenv("FAKE_STOP_DELAY", "0.8", 1)
            setenv("FAKE_UP_SECONDS", "60", 1)
            defer { unsetenv("FAKE_STOP_DELAY"); unsetenv("FAKE_UP_SECONDS") }
            check(sync { session.setDropProtection(false, withReply: $0) } == true, "drop off")
            check(connect(session) == true, "first connect accepted")
            check(waitFor(5) { status(session) == SessionDriverClient.State.connected.rawValue }, "first connected")
            check(disconnect(session), "disconnect starts stopping")
            check(statusDetail(session) == "正在断开…", "entered disconnecting state")

            // Case 2: connect to another server while engine 1 is still stopping.
            let secondReplySem = DispatchSemaphore(value: 0)
            var secondReply: Bool?
            session.connect(server: "vpn-b.example.test", group: "", username: "u", password: "p") { ok in
                secondReply = ok
                secondReplySem.signal()
            }
            // Wait until Case 2 updated state on queue (before 0.8s stop completes).
            let midHandover = waitFor(0.6) {
                session.queue.sync {
                    session.handoverState.activeEngine == nil
                        && session.handoverState.stoppingEngine != nil
                        && session.handoverState.hasSessionIntent
                }
            }
            check(midHandover, "entered mid-handover with activeEngine=nil, hasSessionIntent=true")
            check(status(session) == SessionDriverClient.State.connecting.rawValue
                  && statusDetail(session) != "正在断开…",
                  "Case 2 connect immediately left Disconnecting (state=\(status(session)) detail='\(statusDetail(session))')")

            // App crashes right here during handover while dropProtection is OFF.
            session.harnessOwner(attached: false)
            check(relaunches() == 1, "App crash during connect handover triggered relaunch")
            check(secondReplySem.wait(timeout: .now() + 5) == .success && secondReply == true,
                  "second engine started after handover")
            // Grace period (2s) must expire with no App back and stop the orphan second engine
            // (well before FAKE_UP_SECONDS=60; with dropProtection=false there is no PF record
            // so lastRelease is empty, while grace invokes releaseEverything -> ManualStop).
            check(waitFor(5) {
                session.isIdle && status(session) == SessionDriverClient.State.disconnected.rawValue
            }, "grace period ended orphan engine spawned after handover (idle=\(session.isIdle) state=\(status(session)))")
            let info: (Int, Int)? = sync { reply in session.getSessionInfo { reason, retries in reply((reason, retries)) } }
            check(info?.0 == 1, "orphan engine ended via grace disconnect (reasonCode=\(info?.0 ?? -1))")
            check(!NetworkGuard.shared.isHoldingLocked && !CLIOrchestrator.localNetworkHeldLocked(),
                  "no held state after grace expiry")
        case "prepare-restart-refreshes-relay-and-interface":
            // R4-B1:
            // (1) prepareRestart must refresh stale physical interface and new relay gateway
            //     even when preparedLogin already has the same target server.
            // (2) startEngineInstance failing closed without preparation must publish a
            //     non-empty detail instead of trapping the user behind blank detail.
            let server = "vpn.example.test"
            let target = GatewayAddress(server)!
            check(prepareRelay(session, gateway: "198.51.100.8"), "prepared relay with backup gateway")
            let refreshed: (String, [String])? = session.queue.sync {
                session.preparedLogin = (target, ["198.51.100.7"], "en99", true)
                session.prepareRestart(server: server)
                return session.preparedLogin.map { ($0.physical, $0.gateways) }
            }
            check(refreshed?.0 == "en0", "prepareRestart refreshed stale physical interface (got \(refreshed?.0 ?? "nil"))")
            check(refreshed?.1.contains("198.51.100.8") == true && refreshed?.1.contains("198.51.100.7") == true,
                  "prepareRestart kept verified peer and added current relay gateway (got \(refreshed?.1 ?? []))")
            // Missing preparation fails closed with a non-empty user-visible detail.
            session.queue.sync {
                session.requiresLoginPreparation = true
                session.preparedLogin = nil
            }
            check(connect(session) == false, "unprepared protected connect rejected")
            check(NetworkGuard.shared.isHoldingLocked, "unprepared protected connect still armed fail-closed PF")
            check(statusDetail(session).contains("缺少已验证的登录网关地址"),
                  "unprepared failure published non-empty detail (got '\(statusDetail(session))')")
            check(disconnect(session), "released failure hold")
            assertReleased(scenario)
        case "prelogin-stops-proxy-only-and-distinguishes-pf-hold":
            // R4-B3:
            // (1) Starting pre-login protection stops any running proxy-only session
            //     so it cannot stay active behind a pre-login PF block.
            // (2) While PF holds (normal protection hold), reconcileProxyOnly reports
            //     "网络已拦截，只开代理已暂停" rather than misreporting "本地网络恢复未确认".
            let rules = "proxy:0:127.0.0.1:18080:http\nproxyrule:0:example.test\n"
            check(sync { session.setDirectRuleText(rules, withReply: $0) } == true, "proxy rules set")
            let started: (Bool, String)? = sync { reply in
                session.setProxyOnly(true) { running, reason in reply((running, reason)) }
            }
            check(started?.0 == true, "proxy-only running before protected login")
            let cutoff = DispatchTime.now() + .milliseconds(2500)
            let prelogin: (UInt64, Bool, String)? = sync { reply in
                session.requestProtectedLogin("vpn.example.test", candidate: "", rejected: false,
                                              allowPreparation: false, deadline: cutoff.uptimeNanoseconds) {
                    ticket, ok, _, notice in reply((ticket, ok, notice))
                }
            }
            check(prelogin?.1 == false && NetworkGuard.shared.isHoldingLocked,
                  "uncached protected login armed pre-login PF block")
            let proxyStillRunning: Bool = session.queue.sync { session.proxyOnly != nil }
            check(!proxyStillRunning, "StartLoginHolder stopped proxy-only before pre-login PF")
            let retryProxy: (Bool, String)? = sync { reply in
                session.setProxyOnly(true) { running, reason in reply((running, reason)) }
            }
            check(retryProxy?.0 == false && retryProxy?.1 == "网络已拦截，只开代理已暂停",
                  "reconcileProxyOnly distinguishes PF hold from unconfirmed recovery (got '\(retryProxy?.1 ?? "")')")
            check(disconnect(session), "disconnect releases pre-login PF")
            let resumed: Bool = waitFor(3) { session.queue.sync { session.proxyOnly != nil } }
            check(resumed, "proxy-only resumed automatically after disconnect released PF")
            _ = sync { reply in session.setProxyOnly(false) { running, _ in reply(running) } }
            assertReleased(scenario)
        case "prelogin-defers-direct-prep-while-stopping":
            // R4-B5: while a previous engine is still unwinding during 0-5 s disconnect
            // (activeEngine == nil, stoppingEngine != nil, PF already released),
            // requestProtectedLogin for an uncached server with allowPreparation=true
            // must NOT grant a direct-prep ticket or hijack stopping.intent before
            // routes/DNS finish cleaning up; it returns requestExpired so App retries.
            setenv("FAKE_STOP_DELAY", "1.0", 1)
            setenv("FAKE_UP_SECONDS", "60", 1)
            defer { unsetenv("FAKE_STOP_DELAY"); unsetenv("FAKE_UP_SECONDS") }
            try! Data().write(to: root.appendingPathComponent("current.rules"))
            check(connect(session) == true, "initial connect accepted")
            check(waitFor(5) { status(session) == SessionDriverClient.State.connected.rawValue }, "initial connected")
            check(disconnect(session), "disconnect accepted")
            let midStop = waitFor(0.5) {
                session.queue.sync {
                    session.handoverState.activeEngine == nil
                        && session.handoverState.stoppingEngine != nil
                        && !NetworkGuard.shared.isHoldingLocked
                }
            }
            check(midStop, "in disconnecting teardown with stoppingEngine != nil and PF released")
            let cutoff = DispatchTime.now() + .milliseconds(2500)
            let duringStop: (UInt64, Bool, String)? = sync { reply in
                session.requestProtectedLogin("uncached.example.test", candidate: "", rejected: false,
                                              allowPreparation: true, deadline: cutoff.uptimeNanoseconds) {
                    ticket, ok, _, notice in reply((ticket, ok, notice))
                }
            }
            check(duringStop?.0 == 0 && duringStop?.1 == false
                  && duringStop?.2 == ProtectedLoginNotice.previousSessionStopping
                  && !NetworkGuard.shared.isHoldingLocked && !NetworkGuard.shared.hasPendingLoginDeadlineLocked,
                  "R4-B5/R5-2: uncached prep deferred with previousSessionStopping while stopping (got ticket=\(duringStop?.0 ?? 99) ok=\(duringStop?.1 ?? true) notice='\(duringStop?.2 ?? "")')")
            // Once stopping finishes cleanly, the retry gets a real direct-prep ticket!
            check(waitFor(5) { session.isIdle }, "disconnect teardown finished cleanly")
            let afterStop: (UInt64, Bool, String)? = sync { reply in
                let nextCutoff = DispatchTime.now() + .milliseconds(2500)
                session.requestProtectedLogin("uncached.example.test", candidate: "", rejected: false,
                                              allowPreparation: true, deadline: nextCutoff.uptimeNanoseconds) {
                    ticket, ok, _, notice in reply((ticket, ok, notice))
                }
            }
            check((afterStop?.0 ?? 0) != 0 && !NetworkGuard.shared.isHoldingLocked,
                  "R4-B5: retry after teardown obtains direct-prep ticket")
            check(disconnect(session), "cancelled prep ticket")
            assertReleased(scenario)
        default:
            print("unknown scenario \(scenario)")
            failures += 1
        }
        ProcessSweep.terminateDescendants(grace: 1)
        exit(failures == 0 ? 0 : 1)
    }
}
