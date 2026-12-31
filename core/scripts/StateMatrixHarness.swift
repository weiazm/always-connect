import Foundation

// C-04 Swift orchestration state × event matrix harness (DESIGN §146.1).
// Drives HelperSession, NetworkGuard, CLIOrchestrator with fake pfctl and
// state-specific stand-in openconnect scripts under ALWAYSCONNECT_TEST_ROOT.
// Never touches real pf, routes, or network.
@main
struct StateMatrixHarness {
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

    static func pfFlushes() -> Int {
        pfLog().filter { $0.contains("-F rules") }.count
    }

    static func spawnCount() -> Int {
        let text = (try? String(contentsOf: root.appendingPathComponent("spawns.log"), encoding: .utf8)) ?? ""
        return text.split(separator: "\n").count
    }

    static func signals() -> [String] {
        let text = (try? String(contentsOf: root.appendingPathComponent("signals.log"), encoding: .utf8)) ?? ""
        return text.split(separator: "\n").map(String.init)
    }

    static func currentRules() -> String {
        (try? String(contentsOf: root.appendingPathComponent("current.rules"), encoding: .utf8)) ?? ""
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

    static func connect(_ s: HelperSession, server: String = "vpn.example.test", password: String = "secret-pw") -> Bool? {
        sync { reply in s.connect(server: server, group: "", username: "staff", password: password, withReply: reply) }
    }

    static func disconnect(_ s: HelperSession) -> Bool {
        sync { (reply: @escaping (Bool) -> Void) in s.disconnect { reply(true) } } ?? false
    }

    static func status(_ s: HelperSession) -> (Int, String) {
        sync { reply in s.getStatus { st, d in reply((st, d)) } } ?? (-1, "")
    }

    static func sessionInfo(_ s: HelperSession) -> (Int, Int) {
        sync { reply in s.getSessionInfo { r, c in reply((r, c)) } } ?? (-1, -1)
    }

    static func prepareRelay(_ s: HelperSession, gateway: String) -> Bool {
        let pin = "pin-sha256:" + Data(repeating: 9, count: 32).base64EncodedString()
        let pem: String? = sync { reply in s.prepareRelay(gatewayIp: gateway, serverPin: pin, withReply: reply) }
        return !(pem ?? "").isEmpty
    }

    static func writeOpenConnectScript(_ body: String) {
        let url = root.appendingPathComponent("openconnect")
        try! Data(body.utf8).write(to: url)
        try! FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: url.path)
    }

    static func assertReadOnlyStatusFast(_ s: HelperSession, _ label: String) {
        let t0 = Date()
        let st = status(s)
        let held: Bool? = sync { s.getNetworkHeld(withReply: $0) }
        let ownHeld: Bool? = sync { s.getOwnProtectionHeld(withReply: $0) }
        let info = sessionInfo(s)
        let elapsed = Date().timeIntervalSince(t0)
        check(st.0 >= 0 && held != nil && ownHeld != nil && info.0 >= 0 && elapsed < 1.0,
              "\(label): V4 read-only status answered within 1s (\(String(format: "%.3f", elapsed))s)")
    }

    static func assertReleased(_ label: String) {
        usleep(200_000)
        let log = pfLog()
        let lastLoad = log.lastIndex { $0.contains(" -f ") } ?? -1
        let lastFlush = log.lastIndex { $0.contains("-F rules") } ?? -1
        if lastLoad >= 0 {
            check(lastFlush > lastLoad, "\(label): V2 anchor flushed after last load")
        }
        check(!NetworkGuard.shared.isHoldingLocked && !CLIOrchestrator.localNetworkHeldLocked(),
              "\(label): V2 no held state in memory or on disk")
    }

    static func main() {
        let scenario = CommandLine.arguments.dropFirst().first ?? ""
        let session = HelperSession()
        NetworkGuard.shared.onGraceExpired = {
            session.releaseEverything(reason: NetworkGuard.Reason.appGone)
        }
        let app = "/Applications/AlwaysConnect-test.app"
        if scenario != "updating-helper-adopt" {
            session.harnessOwner(attached: true, appPath: app)
        }
        let spawns = root.appendingPathComponent("spawns.log").path
        let sigs = root.appendingPathComponent("signals.log").path

        switch scenario {
        case "disconnected-matrix":
            // State 1: Disconnected × idempotent disconnect, toggles, rule edits, fast status.
            assertReadOnlyStatusFast(session, "disconnected")
            check(status(session).0 == 0, "disconnected: initial state is 0")
            check(sync { session.updateAllowNetworks(["192.168.1.0/24"], withReply: $0) } != nil,
                  "disconnected: updateAllowNetworks returns promptly")
            check(sync { session.setDirectRuleText("direct.example\n", withReply: $0) } == true,
                  "disconnected: setDirectRuleText succeeds")
            check(sync { session.setDropProtection(false, withReply: $0) } == true,
                  "disconnected: setDropProtection(false) succeeds")
            check(sync { session.setDropProtection(true, withReply: $0) } == true,
                  "disconnected: setDropProtection(true) succeeds")
            check(disconnect(session), "disconnected: idempotent disconnect replies")
            assertReleased("disconnected-matrix")

        case "login-preparing-matrix":
            // State 2: Login preparing (ticket phase + pre-login held phase) ×
            // allow-networks, direct rules, server switch, drop-protection off, disconnect.
            let serverA = "vpn-a.example.test"
            let serverB = "vpn-b.example.test"
            let peerA = "198.51.100.7"
            let peerB = "198.51.100.8"
            try! Data().write(to: root.appendingPathComponent("current.rules"))
            func request(_ server: String, candidate: String = "") -> (UInt64, Bool)? {
                let cutoff = DispatchTime.now() + .milliseconds(2500)
                return sync { reply in
                    session.requestProtectedLogin(server, candidate: candidate, rejected: false,
                                                  allowPreparation: true, deadline: cutoff.uptimeNanoseconds) {
                        ticket, ok, _, _ in reply((ticket, ok))
                    }
                }
            }
            func finish(_ ticket: UInt64, candidate: String) -> Bool? {
                sync { reply in session.finishProtectedLogin(ticket, candidate: candidate) { ok, _, _ in reply(ok) } }
            }

            // (a) Pre-login held phase: edits must preserve V1 (zero pf flushes) and apply allowlist.
            let t1 = request(serverA)?.0 ?? 0
            check(t1 != 0, "login-preparing: ticket issued")
            check(finish(t1, candidate: peerA) == true, "login-preparing: pre-login hold installed")
            let flushesBefore = pfFlushes()
            assertReadOnlyStatusFast(session, "login-preparing-held")
            check(sync { session.updateAllowNetworks(["10.42.0.0/16"], withReply: $0) } == true,
                  "login-preparing: updateAllowNetworks accepted")
            check(!currentRules().contains("10.42.0.0/16"),
                  "login-preparing: V1 pre-login hold does not relax pf to arbitrary allow networks before tunnel")
            check(sync { session.setDirectRuleText("site.example\n", withReply: $0) } == true,
                  "login-preparing: setDirectRuleText accepted")
            check(sync { session.setDirectRuleText("proxy:0 socks5 127.0.0.1 1080\nvia:0:domain:alpha.example\ntunneldns:{\"dns\":{\"primary\":\"198.51.100.53\",\"doh\":false,\"fallback\":{\"target\":\"tunnel\"}},\"rules\":[\"corp.example\"]}\n", withReply: $0) } == true,
                  "login-preparing: DNS/proxy/sitelist update accepted")
            check(sync { session.setEgressProtection("{\"enabled\":true,\"groups\":[]}", withReply: $0) } == true,
                  "login-preparing: setEgressProtection accepted without dropping hold")
            // Idempotent retry-login on same server during login-preparing preserves V1 zero flush.
            let rRetry = request(serverA, candidate: peerA)
            check(rRetry?.0 == 0 && rRetry?.1 == true && pfFlushes() == flushesBefore,
                  "login-preparing: V1 idempotent retry-login preserves hold without flush")
            check(pfFlushes() == flushesBefore && NetworkGuard.shared.isHoldingLocked,
                  "login-preparing: V1 zero pf flushes during rule/allow/egress/DNS/import edits")

            // (b) Server switch while in login-preparing hold: replace pre-login hold with serverB, V1 zero flush.
            let rB = request(serverB, candidate: peerB)
            check(rB?.0 == 0 && rB?.1 == true, "login-preparing: server switch updates hold directly")
            check(pfFlushes() == flushesBefore && NetworkGuard.shared.isHoldingLocked,
                  "login-preparing: V1 zero pf flush during server switch")
            check(currentRules().contains(peerB), "login-preparing: V3 pf updated to new server peer")

            // (c) Turning drop protection off during login-preparing immediately releases pf (V2).
            check(sync { session.setDropProtection(false, withReply: $0) } == true,
                  "login-preparing: setDropProtection(false) replies")
            check(!NetworkGuard.shared.isHoldingLocked && !currentRules().contains("block drop out quick all"),
                  "login-preparing: V2 drop protection off cleared pre-login hold")

            // (d) Re-arm, verify update handoff preserves guard.json, read-only support dir doesn't trap disconnect (V1/V2/V4).
            check(sync { session.setDropProtection(true, withReply: $0) } == true, "login-preparing: re-enable drop protection")
            let t2 = request(serverA)?.0 ?? 0
            check(t2 != 0 && finish(t2, candidate: peerA) == true, "login-preparing: re-armed hold")
            let flushesUpd = pfFlushes()
            session.shutdown(releaseNetwork: false)
            check(pfFlushes() == flushesUpd && NetworkGuard.shared.isHoldingLocked,
                  "login-preparing: V1 update handoff keeps pre-login hold without flush")
            let supportDir = root.appendingPathComponent("support")
            try? FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: supportDir.path)
            _ = sync { session.updateAllowNetworks(["192.168.1.0/24"], withReply: $0) }
            check(NetworkGuard.shared.isHoldingLocked, "login-preparing: V1 read-only support dir keeps hold")
            try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: supportDir.path)
            check(disconnect(session), "login-preparing: V4 disconnect replied")
            assertReleased("login-preparing-matrix")

        case "awaiting-phone-matrix":
            // State 4: Awaiting phone approval × status, allow-networks, direct rules,
            // drop-protection toggle, server switch (replace), disconnect.
            writeOpenConnectScript("""
            #!/bin/sh
            echo spawn >> '\(spawns)'
            read -r pw || true
            trap 'echo TERM >> "\(sigs)"; exit 143' TERM
            trap 'echo HUP >> "\(sigs)"; exit 129' HUP
            printf '> <config-auth client="vpn" type="auth-reply"><auth><username>staff</username><password>%s</password></auth></config-auth>\\n' "$pw"
            while :; do sleep 0.05; done
            """)
            setenv("ALWAYSCONNECT_APPROVAL_QUIET_SECS", "0.1", 1)
            check(prepareRelay(session, gateway: "198.51.100.7"), "awaiting-phone: relay prepared")
            let armHolder = NetworkGuard.shared.newOwnHolder()
            check(NetworkGuard.shared.installLogin(holder: armHolder, physical: "en0",
                                                   gateways: ["198.51.100.7"], port: 443, verify: false) == nil,
                  "awaiting-phone: pre-login guard armed")
            check(connect(session) == true, "awaiting-phone: connect accepted")
            check(waitFor(8) { spawnCount() >= 1 && status(session).0 == 3 },
                  "awaiting-phone: reached state 3 (got \(status(session)))")

            let flushesBefore = pfFlushes()
            let spawnsBefore = spawnCount()
            assertReadOnlyStatusFast(session, "awaiting-phone")
            check(sync { session.updateAllowNetworks(["10.55.0.0/16"], withReply: $0) } == true,
                  "awaiting-phone: updateAllowNetworks accepted")
            check(sync { session.setDirectRuleText("direct-phone.example\n", withReply: $0) } == true,
                  "awaiting-phone: setDirectRuleText accepted")
            let phoneProxyRefused: (Bool, String)? = sync { reply in session.setProxyOnly(true) { ok, msg in reply((ok, msg)) } }
            check(phoneProxyRefused?.0 == false,
                  "awaiting-phone: V1/V7 setProxyOnly(true) refused while drop protection holds")
            usleep(200_000)
            check(pfFlushes() == flushesBefore && NetworkGuard.shared.isHoldingLocked,
                  "awaiting-phone: V1 zero pf flush on rule/allow edits")
            check(spawnCount() == spawnsBefore,
                  "awaiting-phone: V5 zero extra spawn (no duplicate phone push)")

            // Turning drop protection off while awaiting phone releases pf without respawning (V2/V5).
            check(sync { session.setDropProtection(false, withReply: $0) } == true,
                  "awaiting-phone: setDropProtection(false) accepted")
            check(waitFor(3) { !NetworkGuard.shared.isHoldingLocked },
                  "awaiting-phone: V2 guard released when drop protection turned off")
            check(spawnCount() == spawnsBefore,
                  "awaiting-phone: V5 drop protection off did not resend password")

            // Re-enable drop protection and switch server (replace connection) — V1 zero gap.
            check(sync { session.setDropProtection(true, withReply: $0) } == true,
                  "awaiting-phone: setDropProtection(true) accepted")
            let h2 = NetworkGuard.shared.newOwnHolder()
            _ = NetworkGuard.shared.installLogin(holder: h2, physical: "en0",
                                                 gateways: ["198.51.100.8"], port: 443, verify: false)
            let flushesSwitch = pfFlushes()
            check(prepareRelay(session, gateway: "198.51.100.8"), "awaiting-phone: switch relay prepared")
            check(connect(session, server: "vpn-b.example.test") == true, "awaiting-phone: server switch connect accepted")
            check(waitFor(8) { spawnCount() >= spawnsBefore + 1 }, "awaiting-phone: replacement spawned")
            check(pfFlushes() == flushesSwitch && NetworkGuard.shared.isHoldingLocked,
                  "awaiting-phone: V1 zero pf flush during server switch")

            // Manual disconnect from awaiting phone must immediately release (V2/V4).
            check(disconnect(session), "awaiting-phone: V4 manual disconnect replied")
            assertReleased("awaiting-phone-matrix")

        case "awaiting-code-matrix":
            // State 5: Awaiting verification code × status, rule/allow edits, drop protection off,
            // wrong code stops without retry (V5), disconnect releases (V2).
            writeOpenConnectScript("""
            #!/bin/sh
            echo spawn >> '\(spawns)'
            read -r pw || true
            trap 'echo TERM >> "\(sigs)"; exit 143' TERM
            trap 'echo HUP >> "\(sigs)"; exit 129' HUP
            printf '> <config-auth client="vpn" type="auth-reply"><auth><username>staff</username><password>%s</password></auth></config-auth>\\n' "$pw"
            printf 'Got HTTP response: HTTP/1.1 200 OK\\n'
            printf '< <config-auth client="vpn" type="auth-request" aggregate-auth-version="2"><auth id="challenge"><message>Enter OTP</message><form><input type="password" name="answer" label="Response:"></input></form></auth></config-auth>\\n'
            printf 'Response:' >&2
            if read -r ans; then
              printf '> <config-auth client="vpn" type="auth-reply"><auth><password>%s</password></auth></config-auth>\\n' "$ans"
              printf 'Got HTTP response: HTTP/1.1 200 OK\\n'
              printf '< <config-auth client="vpn" type="auth-request"><auth id="main"><error>Login failed.</error></auth></config-auth>\\n'
              printf 'Login failed.\\n' >&2
              exit 1
            fi
            exit 1
            """)
            func challenge() -> (Bool, String)? {
                sync { reply in session.getLoginChallenge { p, q in reply((p, q)) } }
            }
            check(prepareRelay(session, gateway: "198.51.100.7"), "awaiting-code: relay prepared")
            let h = NetworkGuard.shared.newOwnHolder()
            _ = NetworkGuard.shared.installLogin(holder: h, physical: "en0",
                                                 gateways: ["198.51.100.7"], port: 443, verify: false)
            check(connect(session) == true, "awaiting-code: connect accepted")
            check(waitFor(8) { challenge()?.0 == true }, "awaiting-code: challenge surfaced")

            let flushesBefore = pfFlushes()
            let spawnsBefore = spawnCount()
            assertReadOnlyStatusFast(session, "awaiting-code")
            check(sync { session.updateAllowNetworks(["10.66.0.0/16"], withReply: $0) } == true,
                  "awaiting-code: updateAllowNetworks accepted")
            check(sync { session.setDirectRuleText("direct-code.example\n", withReply: $0) } == true,
                  "awaiting-code: setDirectRuleText accepted")
            let codeProxyRefused: (Bool, String)? = sync { reply in session.setProxyOnly(true) { ok, msg in reply((ok, msg)) } }
            check(codeProxyRefused?.0 == false,
                  "awaiting-code: V1/V7 setProxyOnly(true) refused while drop protection holds")
            check(challenge()?.0 == true, "awaiting-code: V3 challenge stays pending after unrelated edits")
            check(pfFlushes() == flushesBefore && NetworkGuard.shared.isHoldingLocked,
                  "awaiting-code: V1 zero pf flush on edits")
            check(spawnCount() == spawnsBefore, "awaiting-code: V5 zero extra spawn")

            // Wrong answer stops cleanly without retrying password, keeping pf held (V1/V5).
            check(sync { session.answerLoginChallenge("000000", withReply: $0) } == true,
                  "awaiting-code: wrong answer forwarded")
            check(waitFor(8) { status(session).0 == 0 && sessionInfo(session).0 == 2 },
                  "awaiting-code: wrong code stops with AuthFailure (info=\(sessionInfo(session)))")
            check(spawnCount() == spawnsBefore, "awaiting-code: V5 wrong code never retries password")
            check(pfFlushes() == flushesBefore && NetworkGuard.shared.isHoldingLocked,
                  "awaiting-code: V1 pf stays held after wrong code stop")

            // Manual disconnect immediately restores direct network (V2/V4).
            check(disconnect(session), "awaiting-code: V4 disconnect after wrong code replied")
            assertReleased("awaiting-code-matrix")

        case "updating-helper-matrix":
            // State 12: Updating background service (SIGTERM with releaseNetwork: false)
            // keeps pf held (V1) and sends SIGHUP instead of SIGTERM (V5).
            writeOpenConnectScript("""
            #!/bin/sh
            echo spawn >> '\(spawns)'
            read -r _ || true
            trap 'echo TERM >> "\(sigs)"; exit 143' TERM
            trap 'echo HUP >> "\(sigs)"; exit 129' HUP
            echo 'Cookie: webvpn=updatecookie; webvpncontext=ok'
            echo 'AC_HOOK connect tun=utun99 gateway=198.51.100.7'
            while :; do sleep 0.05; done
            """)
            check(connect(session) == true, "updating-helper: connect accepted")
            check(waitFor(8) { status(session).0 == 4 }, "updating-helper: connected")
            let flushesBefore = pfFlushes()
            session.shutdown(releaseNetwork: false)
            check(pfFlushes() == flushesBefore && NetworkGuard.shared.isHoldingLocked,
                  "updating-helper: V1 update shutdown keeps pf held without flush")
            check(waitFor(5) { signals().contains("HUP") },
                  "updating-helper: V5 openconnect received SIGHUP (got \(signals()))")
            check(!signals().contains("TERM"),
                  "updating-helper: V5 openconnect did not receive SIGTERM (no logout)")
            // Verify guard.json stayed on disk for replacement helper to adopt.
            let guardFile = root.appendingPathComponent("support/guard.json")
            check(FileManager.default.fileExists(atPath: guardFile.path),
                  "updating-helper: V1 guard.json preserved on disk for replacement service")

        case "updating-helper-adopt":
            // Replacement helper starts in the same boot after updating-helper-matrix:
            // must adopt guard.json into blocking hold with zero gap, and allow immediate disconnect (V1/V2).
            let guardFile = root.appendingPathComponent("support/guard.json")
            let record = NetworkGuard.Record(
                bootSession: BootSession.id ?? "", token: "1001", holder: "own:7", connected: true,
                inputs: .init(tunnelIf: "utun99", gatewayIps: ["198.51.100.7"], physicalIf: "en0",
                              allowNetworks: ["192.168.1.0/24"]))
            try! FileManager.default.createDirectory(at: guardFile.deletingLastPathComponent(),
                                                     withIntermediateDirectories: true)
            try! JSONEncoder().encode(record).write(to: guardFile)
            NetworkGuard.shared.adoptAtStart()
            session.harnessOwner(attached: true, appPath: app)
            check(NetworkGuard.shared.isHoldingLocked, "updating-helper-adopt: V1 replacement adopted hold")
            check(currentRules().contains("block drop out quick all"),
                  "updating-helper-adopt: V1 adopted hold enforces blocking rules")
            assertReadOnlyStatusFast(session, "updating-helper-adopt")
            let flushesAdopt = pfFlushes()
            check(sync { session.updateAllowNetworks(["192.168.1.0/24", "10.77.0.0/16"], withReply: $0) } == true,
                  "updating-helper-adopt: updateAllowNetworks accepted")
            check(sync { session.setDirectRuleText("adopt-direct.example\nproxy:0 socks5 127.0.0.1 1080\nvia:0:domain:adopt-proxy.example\ntunneldns:{\"dns\":{\"primary\":\"198.51.100.53\",\"doh\":false,\"fallback\":{\"target\":\"tunnel\"}},\"rules\":[\"corp.example\"]}\n", withReply: $0) } == true,
                  "updating-helper-adopt: direct/DNS/proxy/sitelist/import edits accepted")
            check(sync { session.setEgressProtection("{\"enabled\":true,\"groups\":[]}", withReply: $0) } == true,
                  "updating-helper-adopt: egress toggle/rules/allow accepted")
            let adoptProxyRefused: (Bool, String)? = sync { reply in session.setProxyOnly(true) { ok, msg in reply((ok, msg)) } }
            check(adoptProxyRefused?.0 == false && !(adoptProxyRefused?.1.isEmpty ?? true),
                  "updating-helper-adopt: V1/V7 proxy-only refused while adopted hold active")
            let cutoffAdopt = DispatchTime.now() + .milliseconds(2500)
            let switchRes: (UInt64, Bool)? = sync { reply in
                session.requestProtectedLogin("vpn-b.example.test", candidate: "198.51.100.8", rejected: false,
                                              allowPreparation: false, deadline: cutoffAdopt.uptimeNanoseconds) {
                    ticket, ok, _, _ in reply((ticket, ok))
                }
            }
            check(switchRes?.1 == true, "updating-helper-adopt: switch/retry updates adopted hold")
            check(pfFlushes() == flushesAdopt && NetworkGuard.shared.isHoldingLocked,
                  "updating-helper-adopt: V1 zero pf flushes across all non-destructive edits & server switch")
            // Re-entering update shutdown keeps guard.json intact (V1).
            session.shutdown(releaseNetwork: false)
            check(pfFlushes() == flushesAdopt && FileManager.default.fileExists(atPath: guardFile.path),
                  "updating-helper-adopt: V1 re-update keeps guard.json and hold")
            // Drop protection off releases adopted hold (V2), then re-arm and test read-only dir + quit release (V2).
            check(sync { session.setDropProtection(false, withReply: $0) } == true,
                  "updating-helper-adopt: setDropProtection(false) accepted")
            check(!NetworkGuard.shared.isHoldingLocked, "updating-helper-adopt: V2 drop protection off released hold")
            check(sync { session.setDropProtection(true, withReply: $0) } == true,
                  "updating-helper-adopt: re-enable drop protection")
            let hRe = NetworkGuard.shared.newOwnHolder()
            _ = NetworkGuard.shared.installLogin(holder: hRe, physical: "en0",
                                                 gateways: ["198.51.100.7"], port: 443, verify: false)
            let adoptSupport = root.appendingPathComponent("support")
            try? FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: adoptSupport.path)
            _ = sync { session.updateAllowNetworks(["192.168.1.0/24"], withReply: $0) }
            try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: adoptSupport.path)
            session.shutdown(releaseNetwork: true)
            assertReleased("updating-helper-adopt")

        case "stopped-rejected-kicked-matrix":
            // States 9 & 10: Password rejected (7) & Server kicked (6).
            // Verify terminal codes, V1 pf kept held, V5 no automatic retry, V2 disconnect releases.
            writeOpenConnectScript("""
            #!/bin/sh
            echo spawn >> '\(spawns)'
            read -r pw || true
            printf '> <config-auth client="vpn" type="auth-reply"><auth><username>staff</username><password>%s</password></auth></config-auth>\\n' "$pw"
            printf 'Got HTTP response: HTTP/1.1 200 OK\\n'
            printf 'Login failed.\\n' >&2
            exit 1
            """)
            let h1 = NetworkGuard.shared.newOwnHolder()
            _ = NetworkGuard.shared.installLogin(holder: h1, physical: "en0",
                                                 gateways: ["198.51.100.7"], port: 443, verify: false)
            let flushesBefore = pfFlushes()
            check(connect(session) == true, "stopped-rejected: connect accepted")
            check(waitFor(8) { status(session).0 == 0 && sessionInfo(session).0 == 7 },
                  "stopped-rejected: reached terminal CredentialsRejected=7 (got \(sessionInfo(session)))")
            usleep(400_000)
            check(spawnCount() == 1, "stopped-rejected: V5 rejected password never retried (spawns=\(spawnCount()))")
            check(pfFlushes() == flushesBefore && NetworkGuard.shared.isHoldingLocked,
                  "stopped-rejected: V1 pf stays held after rejection")
            let rejProxyRefused: (Bool, String)? = sync { reply in session.setProxyOnly(true) { ok, msg in reply((ok, msg)) } }
            check(rejProxyRefused?.0 == false && !(rejProxyRefused?.1.isEmpty ?? true),
                  "stopped-rejected: V1/V7 setProxyOnly(true) refused while held")
            assertReadOnlyStatusFast(session, "stopped-rejected")
            check(disconnect(session), "stopped-rejected: V4 manual disconnect replied")
            assertReleased("stopped-rejected")

            // State 10: Kicked by server repeatedly -> terminal ServerDisconnected = 6.
            try? FileManager.default.removeItem(atPath: spawns)
            writeOpenConnectScript("""
            #!/bin/sh
            echo spawn >> '\(spawns)'
            read -r _ || true
            echo 'Cookie: webvpn=kickcookie; webvpncontext=ok'
            echo 'AC_HOOK connect tun=utun99 gateway=198.51.100.7'
            sleep 0.03
            echo 'Server terminated connection (session expired)' >&2
            echo 'AC_HOOK disconnect-held'
            exit 1
            """)
            let h2 = NetworkGuard.shared.newOwnHolder()
            _ = NetworkGuard.shared.installLogin(holder: h2, physical: "en0",
                                                 gateways: ["198.51.100.7"], port: 443, verify: false)
            let flushesKick = pfFlushes()
            check(connect(session) == true, "stopped-kicked: connect accepted")
            check(waitFor(15) { status(session).0 == 0 && sessionInfo(session).0 == 6 },
                  "stopped-kicked: reached terminal ServerDisconnected=6 (got \(sessionInfo(session)))")
            let kickSpawns = spawnCount()
            usleep(500_000)
            check(spawnCount() == kickSpawns, "stopped-kicked: V5 stops fighting after consecutive kicks")
            check(pfFlushes() == flushesKick && NetworkGuard.shared.isHoldingLocked,
                  "stopped-kicked: V1 pf stays held after kick stop")
            let kickProxyRefused: (Bool, String)? = sync { reply in session.setProxyOnly(true) { ok, msg in reply((ok, msg)) } }
            check(kickProxyRefused?.0 == false && !(kickProxyRefused?.1.isEmpty ?? true),
                  "stopped-kicked: V1/V7 setProxyOnly(true) refused while held")
            assertReadOnlyStatusFast(session, "stopped-kicked")
            check(disconnect(session), "stopped-kicked: V4 manual disconnect replied")
            assertReleased("stopped-kicked")

        case "proxy-only-matrix":
            // State 11: Proxy-only interactions + refusal while held by drop protection (V1/V7).
            let h = NetworkGuard.shared.newOwnHolder()
            _ = NetworkGuard.shared.installLogin(holder: h, physical: "en0",
                                                 gateways: ["198.51.100.7"], port: 443, verify: false)
            let refused: (Bool, String)? = sync { reply in session.setProxyOnly(true) { ok, msg in reply((ok, msg)) } }
            check(refused?.0 == false && !(refused?.1.isEmpty ?? true),
                  "proxy-only: V1/V7 refused with explanation while pf held (got \(String(describing: refused)))")
            check(disconnect(session), "proxy-only: disconnect clears hold")
            assertReleased("proxy-only-held-cleanup")
            check(sync { session.setDirectRuleText("proxy-direct.example\n", withReply: $0) } == true,
                  "proxy-only: rule update accepted in clean state")
            check(sync { session.updateAllowNetworks(["192.168.1.0/24", "10.88.0.0/16"], withReply: $0) } == true,
                  "proxy-only: updateAllowNetworks accepted without arming hold")
            check(sync { session.setDropProtection(false, withReply: $0) } == true
                  && sync { session.setDropProtection(true, withReply: $0) } == true,
                  "proxy-only: drop-protection toggle accepted without arming hold")
            check(!NetworkGuard.shared.isHoldingLocked, "proxy-only: V3 toggles/edits never arm pf hold")
            let prxSupport = root.appendingPathComponent("support")
            try? FileManager.default.createDirectory(at: prxSupport, withIntermediateDirectories: true)
            try? FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: prxSupport.path)
            let stopProxy: (Bool, String)? = sync { reply in session.setProxyOnly(false) { ok, msg in reply((ok, msg)) } }
            try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: prxSupport.path)
            check(stopProxy?.0 == false, "proxy-only: V2/V3 setProxyOnly(false) stops cleanly even under ro support dir")
            assertReadOnlyStatusFast(session, "proxy-only-off")

        case "quit-release-matrix":
            // App quit (`shutdown(releaseNetwork: true)`) across login_preparing, logging_in,
            // awaiting_phone, awaiting_code, stopped_rejected, and stopped_kicked must ALWAYS
            // release pf and restore direct network within 5 s (V2, "退出 = 不开 VPN").
            // (a) login_preparing -> quit
            let hPrep = NetworkGuard.shared.newOwnHolder()
            _ = NetworkGuard.shared.installLogin(holder: hPrep, physical: "en0",
                                                 gateways: ["198.51.100.7"], port: 443, verify: false)
            check(NetworkGuard.shared.isHoldingLocked, "quit-release: login_preparing armed")
            session.shutdown(releaseNetwork: true)
            assertReleased("quit-release-login-preparing")

            // (b) logging_in (with proxy-only refusal check) -> quit
            writeOpenConnectScript("""
            #!/bin/sh
            echo spawn >> '\(spawns)'
            read -r _ || true
            echo 'POST https://vpn.example/'
            while :; do sleep 0.05; done
            """)
            let logPrepared: Bool? = sync { reply in
                session.beginProtectedLogin("vpn.example.test", candidate: "198.51.100.7") { ok, _, _ in reply(ok) }
            }
            check(logPrepared == true, "quit-release: logging_in beginProtectedLogin accepted")
            check(connect(session) == true, "quit-release: logging_in connect accepted")
            check(waitFor(8) { status(session).0 == 2 }, "quit-release: reached logging_in (got \(status(session)))")
            let logProxyRefused: (Bool, String)? = sync { reply in session.setProxyOnly(true) { ok, msg in reply((ok, msg)) } }
            check(logProxyRefused?.0 == false,
                  "quit-release: V1/V7 logging_in refuses setProxyOnly(true) while held")
            session.shutdown(releaseNetwork: true)
            assertReleased("quit-release-logging-in")

            // (c) awaiting_phone -> quit
            writeOpenConnectScript("""
            #!/bin/sh
            echo spawn >> '\(spawns)'
            read -r pw || true
            printf '> <config-auth client="vpn" type="auth-reply"><auth><username>staff</username><password>%s</password></auth></config-auth>\\n' "$pw"
            while :; do sleep 0.05; done
            """)
            setenv("ALWAYSCONNECT_APPROVAL_QUIET_SECS", "0.1", 1)
            let phonePrepared: Bool? = sync { reply in
                session.beginProtectedLogin("vpn.example.test", candidate: "198.51.100.7") { ok, _, _ in reply(ok) }
            }
            check(phonePrepared == true, "quit-release: awaiting_phone beginProtectedLogin accepted")
            check(connect(session) == true, "quit-release: awaiting_phone connect accepted")
            check(waitFor(8) { status(session).0 == 3 }, "quit-release: reached awaiting_phone")
            session.shutdown(releaseNetwork: true)
            assertReleased("quit-release-awaiting-phone")

            // (d) awaiting_code -> quit
            writeOpenConnectScript("""
            #!/bin/sh
            echo spawn >> '\(spawns)'
            read -r pw || true
            printf '> <config-auth client="vpn" type="auth-reply"><auth><username>staff</username><password>%s</password></auth></config-auth>\\n' "$pw"
            printf 'Got HTTP response: HTTP/1.1 200 OK\\n'
            printf '< <config-auth client="vpn" type="auth-request" aggregate-auth-version="2"><auth id="challenge"><message>Enter OTP</message><form><input type="password" name="answer" label="Response:"></input></form></auth></config-auth>\\n'
            printf 'Response:' >&2
            while :; do sleep 0.05; done
            """)
            let codePrepared: Bool? = sync { reply in
                session.beginProtectedLogin("vpn.example.test", candidate: "198.51.100.7") { ok, _, _ in reply(ok) }
            }
            check(codePrepared == true, "quit-release: awaiting_code beginProtectedLogin accepted")
            check(connect(session) == true, "quit-release: awaiting_code connect accepted")
            check(waitFor(8) {
                (sync { reply in session.getLoginChallenge { p, _ in reply(p) } }) == true
            }, "quit-release: reached awaiting_code")
            session.shutdown(releaseNetwork: true)
            assertReleased("quit-release-awaiting-code")

            // (e) stopped_rejected -> quit
            writeOpenConnectScript("""
            #!/bin/sh
            echo spawn >> '\(spawns)'
            read -r pw || true
            printf '> <config-auth client="vpn" type="auth-reply"><auth><username>staff</username><password>%s</password></auth></config-auth>\\n' "$pw"
            printf 'Got HTTP response: HTTP/1.1 200 OK\\n'
            printf 'Login failed.\\n' >&2
            exit 1
            """)
            let rejPrepared: Bool? = sync { reply in
                session.beginProtectedLogin("vpn.example.test", candidate: "198.51.100.7") { ok, _, _ in reply(ok) }
            }
            check(rejPrepared == true, "quit-release: stopped_rejected beginProtectedLogin accepted")
            check(connect(session) == true, "quit-release: stopped_rejected connect accepted")
            check(waitFor(8) { status(session).0 == 0 && sessionInfo(session).0 == 7 },
                  "quit-release: reached stopped_rejected")
            session.shutdown(releaseNetwork: true)
            assertReleased("quit-release-stopped-rejected")

            // (f) stopped_kicked -> quit
            writeOpenConnectScript("""
            #!/bin/sh
            echo spawn >> '\(spawns)'
            read -r _ || true
            echo 'Cookie: webvpn=kickquit; webvpncontext=ok'
            echo 'AC_HOOK connect tun=utun99 gateway=198.51.100.7'
            sleep 0.03
            echo 'Server terminated connection (session expired)' >&2
            echo 'AC_HOOK disconnect-held'
            exit 1
            """)
            let kickPrepared: Bool? = sync { reply in
                session.beginProtectedLogin("vpn.example.test", candidate: "198.51.100.7") { ok, _, _ in reply(ok) }
            }
            check(kickPrepared == true, "quit-release: stopped_kicked beginProtectedLogin accepted")
            check(connect(session) == true, "quit-release: stopped_kicked connect accepted")
            check(waitFor(15) { status(session).0 == 0 && sessionInfo(session).0 == 6 },
                  "quit-release: reached stopped_kicked")
            session.shutdown(releaseNetwork: true)
            assertReleased("quit-release-stopped-kicked")

        case "xpc-surface-matrix":
            // Direct runtime coverage of all 8 additive HelperSession XPC methods
            // tracked in spec/test-matrix.toml: evaluateRule, startProxyProbe,
            // getProxyProbeResult, hasVerifiedRelayTunnel, noteRelayDatagram,
            // noteRelayKeyPermission, recordGatewayRejection, gatewayCertificateRejected.
            // (1) evaluateRule: domain rule, LAN hard rule, and malformed JSON.
            let sampleRules = [Rule(type: .domain, target: "*.direct.example", direction: .direct, isEnabled: true)]
            let rulesJSON = String(decoding: try! JSONEncoder().encode(sampleRules), as: UTF8.self)
            let evalDirect: (Int, String)? = sync { reply in
                session.evaluateRule(app: "com.example.browser", domain: "api.direct.example", ip: "93.184.216.34",
                                     rulesJSON: rulesJSON, defaultMode: 0) { d, r in reply((d, r)) }
            }
            check(evalDirect?.0 == 1 && evalDirect?.1 == "domain-rule",
                  "xpc-surface: V3 evaluateRule matches direct domain (got \(String(describing: evalDirect)))")
            let evalLAN: (Int, String)? = sync { reply in
                session.evaluateRule(app: "com.example.browser", domain: "router.local", ip: "192.168.1.1",
                                     rulesJSON: "[]", defaultMode: 0) { d, r in reply((d, r)) }
            }
            check(evalLAN?.0 == 1 && evalLAN?.1 == "lan-hard-rule",
                  "xpc-surface: V3 evaluateRule matches LAN hard rule (got \(String(describing: evalLAN)))")
            let evalBad: (Int, String)? = sync { reply in
                session.evaluateRule(app: "", domain: "", ip: "", rulesJSON: "{not-json", defaultMode: 0) { d, r in reply((d, r)) }
            }
            check(evalBad?.0 == -1, "xpc-surface: V7 evaluateRule rejects malformed JSON cleanly")

            // (2) startProxyProbe + getProxyProbeResult (invalid server settles cleanly + unknown ticket reports expired).
            let probeStart: (UInt64, String)? = sync { reply in
                session.startProxyProbe("invalid://bad-proxy", rules: "") { t, err in reply((t, err)) }
            }
            check((probeStart?.0 ?? 0) > 0 && (probeStart?.1.isEmpty ?? false),
                  "xpc-surface: V4 startProxyProbe issued ticket (got \(String(describing: probeStart)))")
            if let ticket = probeStart?.0, ticket > 0 {
                var probeJSON = ""
                let settled = waitFor(5) {
                    let res: (Bool, String)? = sync { reply in
                        session.getProxyProbeResult(ticket) { d, j in reply((d, j)) }
                    }
                    if res?.0 == true { probeJSON = res?.1 ?? ""; return true }
                    return false
                }
                check(settled && probeJSON.contains("\"fail\""),
                      "xpc-surface: V4/V7 getProxyProbeResult settled with fail JSON (got \(probeJSON))")
            }
            let expiredProbe: (Bool, String)? = sync { reply in
                session.getProxyProbeResult(999_999) { d, j in reply((d, j)) }
            }
            check(expiredProbe?.0 == true && (expiredProbe?.1.contains("过期") ?? false),
                  "xpc-surface: V7 unknown probe ticket reports expired immediately")

            // (3) Relay XPC methods on a live relay-backed connected engine.
            writeOpenConnectScript("""
            #!/bin/sh
            echo spawn >> '\(spawns)'
            read -r _ || true
            echo 'Cookie: webvpn=xpccookie; webvpncontext=ok'
            echo 'AC_HOOK connect tun=utun99 gateway=198.51.100.7'
            while :; do sleep 0.05; done
            """)
            let pin = "pin-sha256:" + Data(repeating: 9, count: 32).base64EncodedString()
            let wrongPin = "pin-sha256:" + Data(repeating: 1, count: 32).base64EncodedString()
            let xpcPrepared: Bool? = sync { reply in
                session.beginProtectedLogin("vpn.example.test", candidate: "198.51.100.7") { ok, _, _ in reply(ok) }
            }
            check(xpcPrepared == true, "xpc-surface: beginProtectedLogin prepared login_port")
            check(prepareRelay(session, gateway: "198.51.100.7"), "xpc-surface: relay prepared")
            check(connect(session) == true, "xpc-surface: connect accepted")
            check(waitFor(8) { status(session).0 == 4 }, "xpc-surface: connected")
            let flushesXpc = pfFlushes()

            check((sync { reply in session.hasVerifiedRelayTunnel(wrongPin, incident: 0, withReply: reply) }) == false,
                  "xpc-surface: V3 wrong pin hasVerifiedRelayTunnel is false")
            check((sync { reply in session.hasVerifiedRelayTunnel(pin, incident: 0, withReply: reply) }) == true,
                  "xpc-surface: V3 matching pin hasVerifiedRelayTunnel is true")

            check((sync { reply in session.noteRelayDatagram(wrongPin, flow: "en0 50001 192.0.2.11:50002 198.51.100.7:443", withReply: reply) }) == false,
                  "xpc-surface: V3 wrong pin noteRelayDatagram refused")
            check((sync { reply in session.noteRelayDatagram(pin, flow: "en0 50001 192.0.2.11:50002 198.51.100.7:443", withReply: reply) }) != nil,
                  "xpc-surface: V4 matching pin noteRelayDatagram answered promptly")

            check((sync { reply in session.noteRelayKeyPermission(wrongPin, waiting: true, withReply: reply) }) == false,
                  "xpc-surface: V3 wrong pin noteRelayKeyPermission refused")
            check((sync { reply in session.noteRelayKeyPermission(pin, waiting: true, withReply: reply) }) == true,
                  "xpc-surface: V4 matching pin noteRelayKeyPermission(true) accepted")
            check((sync { reply in session.noteRelayKeyPermission(pin, waiting: false, withReply: reply) }) == true,
                  "xpc-surface: V4 matching pin noteRelayKeyPermission(false) accepted")
            check(pfFlushes() == flushesXpc && NetworkGuard.shared.isHoldingLocked,
                  "xpc-surface: V1 zero pf flush across datagram & key permission notifications")

            check((sync { reply in session.recordGatewayRejection(wrongPin, incident: 1, withReply: reply) }) == false,
                  "xpc-surface: V3 wrong pin recordGatewayRejection refused")
            check((sync { reply in session.gatewayCertificateRejected(pin, withReply: reply) }) == true,
                  "xpc-surface: V1/V3 gatewayCertificateRejected accepted for active relay")
            check(pfFlushes() == flushesXpc && NetworkGuard.shared.isHoldingLocked,
                  "xpc-surface: V1 pf stays held after gatewayCertificateRejected under drop protection")
            check(disconnect(session), "xpc-surface: V4 disconnect after cert rejection replied")
            assertReleased("xpc-surface-matrix")

        default:
            print("unknown scenario: \(scenario)")
            failures += 1
        }

        ProcessSweep.terminateDescendants(grace: 1)
        exit(failures == 0 ? 0 : 1)
    }
}
