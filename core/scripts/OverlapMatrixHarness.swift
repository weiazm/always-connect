import Foundation

// Table-driven slow-command overlap matrix harness (DESIGN §145).
// Exercises HelperSession, NetworkGuard, and CLIOrchestrator under
// deterministic mid-pfctl / mid-operation overlap windows, checking the
// four invariants on every (phase x action) cell:
//   1. No firewall gap while drop protection stays on without manual disconnect.
//   2. Direct network restored within 5 s after disconnect / drop-protection off.
//   3. Final state matches the last requested operation.
//   4. All read-only status queries respond within 1 s (no deadlock).
@main
struct OverlapMatrixHarness {
    static let root = URL(fileURLWithPath: ProcessInfo.processInfo.environment["ALWAYSCONNECT_TEST_ROOT"]!)
    static var failures = 0

    enum Phase: String, CaseIterable {
        case firstConnect = "first-connect"
        case loginHold = "login-hold"
        case adoptAtStart = "adopt-at-start"
        case connectedReload = "connected-reload"
        case connectedNetChange = "connected-net-change"
        case reconnectingHold = "reconnecting-hold"
        case handoverSlowPf = "handover-slow-pf"
        case disconnectSlowFlush = "disconnect-slow-flush"
        case queuedReloadDrop = "queued-reload"
        case loginDeadlineFire = "login-deadline"
    }

    enum Action: String, CaseIterable {
        case connectSame = "connect-same"
        case connectSwitch = "connect-switch"
        case disconnect = "disconnect"
        case dropOff = "drop-off"
        case dropOn = "drop-on"
        case dropOffThenOn = "drop-off-then-on"
        case egressOn = "egress-on"
        case egressOff = "egress-off"
        case proxyOnlyOn = "proxy-only-on"
        case proxyOnlyOff = "proxy-only-off"
        case allowNetworks = "allow-networks"
        case directRules = "direct-rules"
        case appQuit = "app-quit"
        case appCrash = "app-crash"
        case helperUpgrade = "helper-upgrade"
        case helperStop = "helper-stop"
        case networkChange = "network-change"
        case systemWake = "system-wake"
        case resolveGateway = "resolve-gateway"
    }

    static func check(_ ok: Bool, _ what: String) {
        if !ok {
            print("FAIL \(what)")
            failures += 1
        }
    }

    static func pfLog() -> [String] {
        let text = (try? String(contentsOf: root.appendingPathComponent("pfctl.log"), encoding: .utf8)) ?? ""
        return text.split(separator: "\n").map(String.init)
    }

    static func enteredLines() -> [String] {
        let text = (try? String(contentsOf: root.appendingPathComponent("pfctl-entered.log"), encoding: .utf8)) ?? ""
        return text.split(separator: "\n").map(String.init)
    }

    static func currentRules() -> String {
        (try? String(contentsOf: root.appendingPathComponent("current.rules"), encoding: .utf8)) ?? ""
    }

    static func relaunches() -> Int {
        let text = (try? String(contentsOf: root.appendingPathComponent("relaunch.log"), encoding: .utf8)) ?? ""
        return text.split(separator: "\n").count
    }

    static func setSlowPf(_ config: String?) {
        let cfg = root.appendingPathComponent("pfctl-slow.cfg")
        let lock = root.appendingPathComponent("pfctl-slow.once.lock")
        try? FileManager.default.removeItem(at: lock)
        if let config {
            try? Data(config.utf8).write(to: cfg, options: .atomic)
        } else {
            try? FileManager.default.removeItem(at: cfg)
        }
    }

    static func waitFor(_ seconds: TimeInterval, pollUs: useconds_t = 20_000, _ condition: () -> Bool) -> Bool {
        let deadline = Date().addingTimeInterval(seconds)
        while Date() < deadline {
            if condition() { return true }
            usleep(pollUs)
        }
        return condition()
    }

    static func waitForSlowEntry(after count: Int, op: String, timeout: TimeInterval = 8) -> Bool {
        waitFor(timeout, pollUs: 10_000) {
            let lines = enteredLines()
            guard lines.count > count else { return false }
            return lines[count...].contains { $0.hasPrefix(op + " ") }
        }
    }

    static func sync<T>(timeout: TimeInterval = 10, _ body: (@escaping (T) -> Void) -> Void) -> T? {
        let done = DispatchSemaphore(value: 0)
        var value: T?
        body { value = $0; done.signal() }
        return done.wait(timeout: .now() + timeout) == .timedOut ? nil : value
    }

    static func status(_ s: HelperSession) -> Int {
        sync(timeout: 3) { reply in s.getStatus { state, _ in reply(state) } } ?? -1
    }

    static func connect(_ s: HelperSession, server: String = "vpn1.example.test", password: String = "p") -> Bool? {
        sync(timeout: 10) { reply in
            s.connect(server: server, group: "", username: "u", password: password, withReply: reply)
        }
    }

    static func disconnect(_ s: HelperSession) -> Bool {
        sync(timeout: 10) { (reply: @escaping (Bool) -> Void) in s.disconnect { reply(true) } } ?? false
    }

    static func writeGuardRecord(connected: Bool, token: String = "10055") {
        let guardFile = root.appendingPathComponent("support/guard.json")
        let record = NetworkGuard.Record(
            bootSession: BootSession.id ?? "", token: token, holder: "own:9", connected: connected,
            inputs: .init(tunnelIf: "utun99", gatewayIps: ["198.51.100.7"], physicalIf: "en0",
                          allowNetworks: ["192.168.1.0/24"],
                          localDNSServers: ["192.168.1.1"], directTable: true))
        try? FileManager.default.createDirectory(at: guardFile.deletingLastPathComponent(),
                                                 withIntermediateDirectories: true)
        try! JSONEncoder().encode(record).write(to: guardFile)
    }

    static func egressJSON(enabled: Bool) -> String {
        let group = EgressProtection.Group(id: 1, name: "Fixture", enabled: true,
                                           sites: ["site.example"], expect: ["ZZ"])
        let cfg = EgressProtection(enabled: enabled, groups: [group])
        return String(decoding: try! JSONEncoder().encode(cfg), as: UTF8.self)
    }

    /// Invariant 4: all 8 read-only status queries respond within 1 s, even
    /// while a slow pfctl and an overlapping write action are in flight.
    static func probeStatusResponsive(_ session: HelperSession, label: String) {
        let started = Date()
        let st: Int? = sync(timeout: 2) { reply in session.getStatus { code, _ in reply(code) } }
        let info: Int? = sync(timeout: 2) { reply in session.getSessionInfo { reason, _ in reply(reason) } }
        let held: Bool? = sync(timeout: 2) { session.getNetworkHeld(withReply: $0) }
        let ownHeld: Bool? = sync(timeout: 2) { session.getOwnProtectionHeld(withReply: $0) }
        let egress: String? = sync(timeout: 2) { session.getEgressStatus(withReply: $0) }
        let split: String? = sync(timeout: 2) { session.getSplitStatus(withReply: $0) }
        let activity: Int? = sync(timeout: 2) { reply in session.getSplitActivity { _, count, _ in reply(count) } }
        let stats: String? = sync(timeout: 2) { reply in session.getStats { a, _, _ in reply("\(a)") } }
        let elapsed = Date().timeIntervalSince(started)
        let allReplied = st != nil && info != nil && held != nil && ownHeld != nil
            && egress != nil && split != nil && activity != nil && stats != nil
        check(allReplied && elapsed < 1.0,
              "inv4[\(label)]: all 8 read-only status queries replied within 1.0s (ok=\(allReplied), \(String(format: "%.3f", elapsed))s)")
    }

    /// Invariant 1: once PF loaded rules, no flush (-F rules / -F Tables) or
    /// release (-X) may occur in the recorded pfctl timeline while protection
    /// must remain continuous.
    static func assertNoFirewallGap(_ log: [String], label: String) {
        guard let firstLoad = log.firstIndex(where: { $0.contains(" -f ") }) else {
            check(false, "inv1[\(label)]: expected at least one pfctl load")
            return
        }
        let afterLoad = Array(log[(firstLoad + 1)...])
        let bad = afterLoad.filter { $0.contains("-F rules") || $0.contains("-F Tables") || $0.hasPrefix("-X ") }
        check(bad.isEmpty, "inv1[\(label)]: no firewall gap after first load (unexpected: \(bad))")
    }

    /// Invariant 2: after disconnect or drop-protection off, direct network is
    /// restored within 5 s with no lingering block or pf reference leak, and
    /// nothing reloads pf afterwards.
    static func assertDirectRestored(within deadlineStart: Date, label: String, adoptedReferences: Int = 0,
                                     checkNoReload: Bool = true) {
        let cleared = waitFor(5.0, pollUs: 25_000) {
            !NetworkGuard.shared.isHoldingLocked
                && !CLIOrchestrator.localNetworkHeldLocked()
                && !currentRules().contains("block drop out quick all")
        }
        let elapsed = Date().timeIntervalSince(deadlineStart)
        check(cleared && elapsed <= 5.0,
              "inv2[\(label)]: direct network restored within 5s (cleared=\(cleared), \(String(format: "%.3f", elapsed))s, holding=\(NetworkGuard.shared.isHoldingLocked))")
        let log = pfLog()
        let lastLoad = log.lastIndex { $0.contains(" -f ") } ?? -1
        let lastFlush = log.lastIndex { $0.contains("-F rules") } ?? -1
        if lastLoad >= 0 {
            check(lastFlush > lastLoad, "inv2[\(label)]: anchor flushed after last load (lastLoad=\(lastLoad), lastFlush=\(lastFlush))")
        }
        let enables = log.filter { $0 == "-E" }.count
        let releases = log.filter { $0.hasPrefix("-X ") }.count
        check(enables + adoptedReferences == releases,
              "inv2[\(label)]: pf references balanced (\(enables) -E + \(adoptedReferences) adopted vs \(releases) -X)")
        if checkNoReload {
            let loadCount = log.filter { $0.contains(" -f ") }.count
            usleep(600_000)
            let laterLoads = pfLog().filter { $0.contains(" -f ") }.count
            check(laterLoads == loadCount && !NetworkGuard.shared.isHoldingLocked,
                  "inv2[\(label)]: no late pf reload after restore (loads \(loadCount)->\(laterLoads), holding=\(NetworkGuard.shared.isHoldingLocked))")
        }
    }

    static func setupConnectedBase(_ session: HelperSession, withSplit: Bool = true) -> Bool {
        if withSplit {
            guard sync(timeout: 5, { session.setDirectRuleText("full:direct.example\ndirectnet:203.0.113.0/24", withReply: $0) }) == true else {
                return false
            }
            guard sync(timeout: 5, { session.updateAllowNetworks(["192.168.0.0/16", "198.51.100.9/32"], withReply: $0) }) == true else {
                return false
            }
        }
        guard connect(session, server: "vpn1.example.test") == true else { return false }
        return waitFor(10) {
            status(session) == SessionDriverClient.State.connected.rawValue && NetworkGuard.shared.isHoldingLocked
        }
    }

    static func runCell(phase: Phase, action: Action) {
        let label = "\(phase.rawValue)__\(action.rawValue)"
        let session = HelperSession()
        NetworkGuard.shared.onGraceExpired = {
            session.releaseEverything(reason: NetworkGuard.Reason.appGone)
        }
        let fakeApp = root.appendingPathComponent("AlwaysConnect.app")
        try? FileManager.default.createDirectory(at: fakeApp, withIntermediateDirectories: true)
        session.harnessOwner(attached: true, appPath: fakeApp.path)

        var adoptedRefs = 0
        let bgDone = DispatchGroup()
        var bgConnectReply: Bool?
        var bgDisconnectDone = false

        // Stage 1: prepare precondition and enter deterministic slow-pfctl window.
        let enteredBefore: Int
        let slowOp: String
        switch phase {
        case .firstConnect:
            enteredBefore = enteredLines().count
            slowOp = "load"
            setSlowPf("load=0.55\nonce=1\n")
            bgDone.enter()
            session.connect(server: "vpn1.example.test", group: "", username: "u", password: "p") { ok in
                bgConnectReply = ok
                bgDone.leave()
            }
        case .loginHold:
            enteredBefore = enteredLines().count
            slowOp = "load"
            setSlowPf("load=0.55\nonce=1\n")
            let holder = NetworkGuard.shared.newOwnHolder()
            bgDone.enter()
            DispatchQueue.global(qos: .userInitiated).async {
                _ = NetworkGuard.shared.installLogin(holder: holder, physical: "en0",
                                                     gateways: ["198.51.100.7"], port: 443, verify: false)
                bgDone.leave()
            }
        case .adoptAtStart:
            writeGuardRecord(connected: true, token: "10055")
            adoptedRefs = 1
            enteredBefore = enteredLines().count
            slowOp = "load"
            setSlowPf("load=0.55\nonce=1\n")
            bgDone.enter()
            DispatchQueue.global(qos: .userInitiated).async {
                NetworkGuard.shared.adoptAtStart()
                bgDone.leave()
            }
        case .connectedReload:
            check(setupConnectedBase(session, withSplit: true), "setup[\(label)]: connected base ready")
            enteredBefore = enteredLines().count
            slowOp = "load"
            setSlowPf("load=0.55\nonce=1\n")
            bgDone.enter()
            session.updateAllowNetworks(["192.168.0.0/16", "198.51.100.9/32", "172.16.0.0/12"]) { _ in
                bgDone.leave()
            }
        case .connectedNetChange:
            check(setupConnectedBase(session, withSplit: true), "setup[\(label)]: connected base ready")
            enteredBefore = enteredLines().count
            slowOp = "load"
            setSlowPf("load=0.55\nonce=1\n")
            bgDone.enter()
            session.queue.async {
                session.engine?.notifyNetworkChanged()
            }
            session.updateAllowNetworks(["192.168.50.0/24", "198.51.100.9/32"]) { _ in
                bgDone.leave()
            }
        case .reconnectingHold:
            setenv("FAKE_UP_SECONDS", "1", 1)
            check(setupConnectedBase(session, withSplit: true), "setup[\(label)]: connected base before drop ready")
            enteredBefore = enteredLines().count
            slowOp = "load"
            setSlowPf("load=0.55\nonce=1\n")
        case .handoverSlowPf:
            check(setupConnectedBase(session, withSplit: true), "setup[\(label)]: connected base before handover ready")
            enteredBefore = enteredLines().count
            slowOp = "load"
            setSlowPf("load=0.55\nonce=1\n")
            bgDone.enter()
            session.connect(server: "vpn2.example.test", group: "", username: "u", password: "p") { ok in
                bgConnectReply = ok
                bgDone.leave()
            }
        case .disconnectSlowFlush:
            check(setupConnectedBase(session, withSplit: true), "setup[\(label)]: connected base before disconnect ready")
            enteredBefore = enteredLines().count
            slowOp = "flush"
            setSlowPf("flush=0.55\nonce=1\n")
            bgDone.enter()
            session.disconnect {
                bgDisconnectDone = true
                bgDone.leave()
            }
        case .queuedReloadDrop:
            check(setupConnectedBase(session, withSplit: true), "setup[\(label)]: connected base before queued reload ready")
            enteredBefore = enteredLines().count
            slowOp = "load"
            setSlowPf("load=0.55\nonce=1\n")
            bgDone.enter()
            session.updateAllowNetworks(["192.168.10.0/24", "198.51.100.9/32"]) { _ in
                session.updateAllowNetworks(["192.168.20.0/24", "198.51.100.9/32"]) { _ in
                    bgDone.leave()
                }
            }
        case .loginDeadlineFire:
            try? Data().write(to: root.appendingPathComponent("current.rules"))
            let cutoff = DispatchTime.now() + .milliseconds(600)
            let ticket: UInt64 = sync(timeout: 5) { reply in
                session.requestProtectedLogin("vpn1.example.test", candidate: "", rejected: false,
                                              allowPreparation: true, deadline: cutoff.uptimeNanoseconds) { t, _, _, _ in
                    reply(t)
                }
            } ?? 0
            check(ticket != 0, "setup[\(label)]: armed login deadline ticket")
            enteredBefore = enteredLines().count
            slowOp = "load"
            setSlowPf("load=0.22\nonce=1\n")
        }

        let hitWindow = waitForSlowEntry(after: enteredBefore, op: slowOp, timeout: 10)
        check(hitWindow, "window[\(label)]: entered slow pfctl \(slowOp) window")
        let engineBeforeAction: ObjectIdentifier? = session.queue.sync { session.engine.map(ObjectIdentifier.init) }

        // Stage 2: interleave action B right in the middle of slow pfctl AND probe status concurrently.
        let statusGroup = DispatchGroup()
        statusGroup.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            usleep(40_000)
            probeStatusResponsive(session, label: "\(label)-mid")
            statusGroup.leave()
        }

        let actionStart = Date()
        let actionDone = DispatchGroup()
        var actionBool: Bool?
        var actionProxyResult: (Bool, String)?
        var actionResolvedIPs: [String]?

        switch action {
        case .connectSame:
            actionDone.enter()
            session.connect(server: "vpn1.example.test", group: "", username: "u", password: "p") { ok in
                actionBool = ok
                actionDone.leave()
            }
        case .connectSwitch:
            actionDone.enter()
            session.connect(server: "vpn3.example.test", group: "", username: "u", password: "p") { ok in
                actionBool = ok
                actionDone.leave()
            }
        case .disconnect:
            actionDone.enter()
            session.disconnect {
                actionBool = true
                actionDone.leave()
            }
        case .dropOff:
            actionDone.enter()
            session.setDropProtection(false) { ok in
                actionBool = ok
                actionDone.leave()
            }
        case .dropOn:
            actionDone.enter()
            session.setDropProtection(true) { ok in
                actionBool = ok
                actionDone.leave()
            }
        case .dropOffThenOn:
            actionDone.enter()
            session.setDropProtection(false) { _ in
                session.setDropProtection(true) { ok in
                    actionBool = ok
                    actionDone.leave()
                }
            }
        case .egressOn:
            actionDone.enter()
            session.setEgressProtection(egressJSON(enabled: true)) { ok in
                actionBool = ok
                actionDone.leave()
            }
        case .egressOff:
            actionDone.enter()
            session.setEgressProtection(egressJSON(enabled: false)) { ok in
                actionBool = ok
                actionDone.leave()
            }
        case .proxyOnlyOn:
            actionDone.enter()
            session.setProxyOnly(true) { ok, err in
                actionProxyResult = (ok, err)
                actionDone.leave()
            }
        case .proxyOnlyOff:
            actionDone.enter()
            session.setProxyOnly(false) { ok, err in
                actionProxyResult = (ok, err)
                actionDone.leave()
            }
        case .allowNetworks:
            actionDone.enter()
            session.updateAllowNetworks(["10.77.0.0/16"]) { ok in
                actionBool = ok
                actionDone.leave()
            }
        case .directRules:
            actionDone.enter()
            session.setDirectRuleText("full:new-site.example\ndirectnet:203.0.113.0/24") { ok in
                actionBool = ok
                actionDone.leave()
            }
        case .appQuit:
            actionDone.enter()
            session.disconnect {
                DispatchQueue.global(qos: .userInitiated).async {
                    session.harnessOwner(attached: false)
                    actionBool = true
                    actionDone.leave()
                }
            }
        case .appCrash:
            actionDone.enter()
            DispatchQueue.global(qos: .userInitiated).async {
                session.harnessOwner(attached: false)
                actionBool = true
                actionDone.leave()
            }
        case .helperUpgrade:
            actionDone.enter()
            DispatchQueue.global(qos: .userInitiated).async {
                session.shutdown(releaseNetwork: false)
                actionBool = true
                actionDone.leave()
            }
        case .helperStop:
            actionDone.enter()
            DispatchQueue.global(qos: .userInitiated).async {
                session.shutdown(releaseNetwork: true)
                actionBool = true
                actionDone.leave()
            }
        case .networkChange:
            actionDone.enter()
            session.queue.async {
                session.engine?.notifyNetworkChanged()
            }
            session.updateAllowNetworks(["10.88.0.0/16"]) { ok in
                actionBool = ok
                actionDone.leave()
            }
        case .systemWake:
            actionDone.enter()
            session.queue.async {
                session.engine?.notifySystemWake()
                actionBool = true
                actionDone.leave()
            }
        case .resolveGateway:
            actionDone.enter()
            session.resolveGatewayIPv4("localhost") { ips in
                actionResolvedIPs = ips
                actionDone.leave()
            }
        }

        // Wait for both in-flight background op, action B, and status probe to finish.
        check(statusGroup.wait(timeout: .now() + 5) == .success, "inv4[\(label)]: status probe did not hang")
        check(actionDone.wait(timeout: .now() + 12) == .success, "inv4[\(label)]: interleaved action did not deadlock")
        check(bgDone.wait(timeout: .now() + 12) == .success, "inv4[\(label)]: background op did not deadlock")
        _ = (bgConnectReply, bgDisconnectDone)
        setSlowPf(nil)

        // Probe status once more post-overlap.
        probeStatusResponsive(session, label: "\(label)-post")

        // Stage 3: verify invariants 1, 2, 3 depending on the semantic outcome.
        let logBeforeTeardown = pfLog()

        switch action {
        case .disconnect:
            check(actionBool == true, "inv3[\(label)]: disconnect replied")
            assertDirectRestored(within: actionStart, label: label, adoptedReferences: adoptedRefs)
            check(waitFor(5) { status(session) == SessionDriverClient.State.disconnected.rawValue },
                  "inv3[\(label)]: final state disconnected (got \(status(session)))")

        case .appQuit:
            check(actionBool == true, "inv3[\(label)]: appQuit completed")
            assertDirectRestored(within: actionStart, label: label, adoptedReferences: adoptedRefs)
            check(relaunches() == 0, "inv3[\(label)]: normal quit must not relaunch App (got \(relaunches()))")

        case .helperStop:
            check(actionBool == true, "inv3[\(label)]: helperStop completed")
            assertDirectRestored(within: actionStart, label: label, adoptedReferences: adoptedRefs)

        case .dropOff:
            check(actionBool == true, "inv3[\(label)]: setDropProtection(false) replied")
            assertDirectRestored(within: actionStart, label: label, adoptedReferences: adoptedRefs)
            check(!NetworkGuard.shared.isBlockingOwnSnapshot,
                  "inv3[\(label)]: own protection snapshot false after dropOff")
            // V2 (full timeline, not just end state): once dropOff flushed PF,
            // no queued engine event may re-enable (-E) or reload (-f -) PF afterwards.
            let dropLog = pfLog()
            let firstFlushAfterDrop: Int? = {
                guard let firstLoad = dropLog.firstIndex(where: { $0.contains(" -f ") }) else { return nil }
                return dropLog[(firstLoad + 1)...].firstIndex(where: { $0.contains("-F rules") })
            }()
            if let flushIdx = firstFlushAfterDrop, phase != .disconnectSlowFlush {
                let reloadsAfterFlush = dropLog[(flushIdx + 1)...].filter { $0.contains(" -f ") || $0 == "-E" }
                check(reloadsAfterFlush.isEmpty,
                      "inv2[\(label)]: no ghost PF reload after dropOff flushed (found: \(reloadsAfterFlush))")
            }
            // Clean up any still-running unprotected engine.
            let stopStart = Date()
            check(disconnect(session), "teardown[\(label)]: final disconnect replied")
            assertDirectRestored(within: stopStart, label: "\(label)-teardown", adoptedReferences: adoptedRefs, checkNoReload: false)

        case .dropOffThenOn:
            check(actionBool == true, "inv3[\(label)]: dropOffThenOn replied")
            let hasEngine = (phase != .loginHold && phase != .adoptAtStart && phase != .disconnectSlowFlush && phase != .loginDeadlineFire)
            if hasEngine {
                check(waitFor(6) { NetworkGuard.shared.isHoldingLocked },
                      "inv3[\(label)]: drop protection re-enabled after off->on")
            }
            let stopStart = Date()
            check(disconnect(session), "teardown[\(label)]: disconnect replied")
            assertDirectRestored(within: stopStart, label: "\(label)-teardown", adoptedReferences: adoptedRefs)

        case .connectSame, .connectSwitch:
            if phase == .loginDeadlineFire {
                // requestProtectedLogin enabled requiresLoginPreparation; an unprepared
                // connect while the deadline is firing must fail closed and keep PF held.
                check(actionBool == false, "inv3[\(label)]: unprepared connect refused during loginDeadlineFire (reply=\(String(describing: actionBool)))")
                assertNoFirewallGap(logBeforeTeardown, label: label)
                check(NetworkGuard.shared.isHoldingLocked, "inv1[\(label)]: PF hold stays active after refused unprepared connect")
                let stopStart = Date()
                check(disconnect(session), "teardown[\(label)]: disconnect replied")
                assertDirectRestored(within: stopStart, label: "\(label)-teardown", adoptedReferences: adoptedRefs, checkNoReload: false)
                break
            }
            check(actionBool == true, "inv3[\(label)]: connect accepted (reply=\(String(describing: actionBool)))")
            if phase != .disconnectSlowFlush {
                assertNoFirewallGap(logBeforeTeardown, label: label)
            }
            let expectsNewEngine = (action == .connectSwitch) || (engineBeforeAction == nil) || (phase == .disconnectSlowFlush) || (phase == .handoverSlowPf)
            let expectedServer = (action == .connectSwitch) ? "vpn3.example.test" : "vpn1.example.test"
            // Wait for the requested connection (exact target server + live tunnel) to converge.
            let reached = waitFor(12) {
                let (currentEngine, hasTunnel, activeServer) = session.queue.sync {
                    (session.engine.map(ObjectIdentifier.init), session.engine?.tunnelInterface != nil, session.activeServer)
                }
                let engineMatches = !expectsNewEngine || (currentEngine != nil && currentEngine != engineBeforeAction)
                return engineMatches && hasTunnel && activeServer == expectedServer
                    && status(session) == SessionDriverClient.State.connected.rawValue
                    && NetworkGuard.shared.isHoldingLocked
            }
            check(reached, "inv3[\(label)]: final state reached connected with PF held (status=\(status(session)), holding=\(NetworkGuard.shared.isHoldingLocked))")
            // Wait briefly to confirm no late shutdown of old engine tears down the new session.
            usleep(500_000)
            check(status(session) == SessionDriverClient.State.connected.rawValue && NetworkGuard.shared.isHoldingLocked,
                  "inv3[\(label)]: connection stayed connected after old engine wind-down (status=\(status(session)), holding=\(NetworkGuard.shared.isHoldingLocked))")
            if phase != .disconnectSlowFlush {
                assertNoFirewallGap(pfLog(), label: "\(label)-settled")
            }
            let stopStart = Date()
            check(disconnect(session), "teardown[\(label)]: disconnect replied")
            assertDirectRestored(within: stopStart, label: "\(label)-teardown", adoptedReferences: adoptedRefs)

        case .appCrash:
            if phase == .disconnectSlowFlush {
                // Disconnect was already user-initiated; crash afterwards must not relaunch or hold.
                assertDirectRestored(within: actionStart, label: label, adoptedReferences: adoptedRefs)
                check(relaunches() == 0, "inv3[\(label)]: crash after user disconnect must not relaunch")
            } else {
                assertNoFirewallGap(logBeforeTeardown, label: label)
                check(NetworkGuard.shared.isHoldingLocked, "inv3[\(label)]: hold preserved after App crash")
                check(relaunches() >= 1, "inv3[\(label)]: App crash during hold triggered relaunch (got \(relaunches()))")
                // Grace expires (ALWAYSCONNECT_TEST_GRACE=2) -> must release cleanly.
                let graceStart = Date()
                assertDirectRestored(within: graceStart, label: "\(label)-grace", adoptedReferences: adoptedRefs)
            }

        case .helperUpgrade:
            if phase == .disconnectSlowFlush {
                assertDirectRestored(within: actionStart, label: label, adoptedReferences: adoptedRefs)
            } else {
                assertNoFirewallGap(logBeforeTeardown, label: label)
                check(NetworkGuard.shared.isHoldingLocked, "inv3[\(label)]: helper upgrade keeps PF hold")
                let stopStart = Date()
                check(disconnect(session), "teardown[\(label)]: disconnect after upgrade")
                assertDirectRestored(within: stopStart, label: "\(label)-teardown", adoptedReferences: adoptedRefs, checkNoReload: false)
            }

        case .proxyOnlyOn:
            if phase != .disconnectSlowFlush {
                assertNoFirewallGap(logBeforeTeardown, label: label)
                check(NetworkGuard.shared.isHoldingLocked, "inv3[\(label)]: PF hold intact after proxyOnlyOn")
                check(actionProxyResult?.0 == false,
                      "inv3[\(label)]: setProxyOnly(true) rejected while held/active (got \(String(describing: actionProxyResult)))")
                if phase == .loginHold || phase == .adoptAtStart || phase == .loginDeadlineFire {
                    // R4-B3: active PF hold reports "网络已拦截，只开代理已暂停"
                    // rather than misreporting unconfirmed local network recovery.
                    check(actionProxyResult?.1 == "网络已拦截，只开代理已暂停",
                          "inv3[\(label)]: engine-less hold reports PF-held pause notice (got \(String(describing: actionProxyResult)))")
                }
            }
            let stopStart = Date()
            check(disconnect(session), "teardown[\(label)]: disconnect replied")
            assertDirectRestored(within: stopStart, label: "\(label)-teardown", adoptedReferences: adoptedRefs, checkNoReload: false)

        case .resolveGateway:
            if phase != .disconnectSlowFlush {
                assertNoFirewallGap(logBeforeTeardown, label: label)
                check(NetworkGuard.shared.isHoldingLocked, "inv3[\(label)]: PF hold intact after resolveGateway")
                if phase == .loginHold || phase == .loginDeadlineFire {
                    check(actionResolvedIPs == [],
                          "inv1/inv3[\(label)]: resolveGatewayIPv4 blocked during loginHold (got \(String(describing: actionResolvedIPs)))")
                }
            }
            let stopStart = Date()
            check(disconnect(session), "teardown[\(label)]: disconnect replied")
            assertDirectRestored(within: stopStart, label: "\(label)-teardown", adoptedReferences: adoptedRefs, checkNoReload: false)

        case .allowNetworks:
            check(actionBool == true, "inv3[\(label)]: updateAllowNetworks replied")
            if phase != .disconnectSlowFlush {
                assertNoFirewallGap(logBeforeTeardown, label: label)
                check(NetworkGuard.shared.isHoldingLocked, "inv3[\(label)]: PF hold intact")
                if phase != .loginHold && phase != .loginDeadlineFire {
                    let applied = waitFor(5) {
                        currentRules().contains("10.77.0.0/16") && !currentRules().contains("192.168.0.0/16")
                    }
                    check(applied, "inv3[\(label)]: latest allowNetworks 10.77.0.0/16 applied and old 192.168.0.0/16 gone")
                }
            }
            let stopStart = Date()
            check(disconnect(session), "teardown[\(label)]: disconnect replied")
            assertDirectRestored(within: stopStart, label: "\(label)-teardown", adoptedReferences: adoptedRefs, checkNoReload: false)

        case .directRules:
            check(actionBool == true, "inv3[\(label)]: setDirectRuleText replied")
            if phase != .disconnectSlowFlush {
                assertNoFirewallGap(logBeforeTeardown, label: label)
                check(NetworkGuard.shared.isHoldingLocked, "inv3[\(label)]: PF hold intact")
                if phase == .connectedReload || phase == .connectedNetChange {
                    // §115: direct rules update while connected must not drop allowlist proxy server.
                    check(currentRules().contains("198.51.100.9/32"),
                          "inv3[\(label)]: proxy server allowlist kept after directRules update")
                }
            }
            let stopStart = Date()
            check(disconnect(session), "teardown[\(label)]: disconnect replied")
            assertDirectRestored(within: stopStart, label: "\(label)-teardown", adoptedReferences: adoptedRefs, checkNoReload: false)

        case .egressOn:
            check(actionBool == true, "inv3[\(label)]: setEgressProtection(true) accepted while dropProtection=on")
            if phase != .disconnectSlowFlush {
                assertNoFirewallGap(logBeforeTeardown, label: label)
                check(NetworkGuard.shared.isHoldingLocked, "inv3[\(label)]: PF hold intact during egressOn")
            }
            let stopStart = Date()
            check(disconnect(session), "teardown[\(label)]: disconnect replied")
            assertDirectRestored(within: stopStart, label: "\(label)-teardown", adoptedReferences: adoptedRefs, checkNoReload: false)

        case .egressOff, .dropOn, .proxyOnlyOff, .networkChange, .systemWake:
            if phase != .disconnectSlowFlush {
                assertNoFirewallGap(logBeforeTeardown, label: label)
                check(NetworkGuard.shared.isHoldingLocked, "inv3[\(label)]: PF hold intact after \(action.rawValue)")
            }
            let stopStart = Date()
            check(disconnect(session), "teardown[\(label)]: disconnect replied")
            assertDirectRestored(within: stopStart, label: "\(label)-teardown", adoptedReferences: adoptedRefs, checkNoReload: false)
        }

        ProcessSweep.terminateDescendants(grace: 1)
    }

    static func main() {
        let args = Array(CommandLine.arguments.dropFirst())
        if args.first == "--list" {
            for p in Phase.allCases {
                for a in Action.allCases {
                    print("\(p.rawValue) \(a.rawValue)")
                }
            }
            exit(0)
        }
        guard args.count >= 2,
              let phase = Phase(rawValue: args[0]),
              let action = Action(rawValue: args[1]) else {
            fputs("Usage: OverlapMatrixHarness --list | <phase> <action>\n", stderr)
            exit(2)
        }
        runCell(phase: phase, action: action)
        exit(failures == 0 ? 0 : 1)
    }
}
