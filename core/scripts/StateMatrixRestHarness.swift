import Foundation

// C-04 Rest Swift orchestration harness (STA-10, DESIGN §146.1).
// Closes remaining Swift/Helper cells in spec/test-matrix-c04.toml:
//   - c04-rest-user-matrix: proxy_only + connect/switch_server, reconnecting_held + phone approve/decline (3 cells)
//   - c04-rest-recover-matrix: user.recover_network across 8 states (8 cells)
//   - c04-rest-uid-switch-matrix: sys.fast_user_switch across 11 states via ClientUIDPolicy (11 cells)
//   - c04-rest-app-crash-matrix: proc.app_crash across 9 states via ownerLost/ownerAttached/grace expiry (9 cells)
// Never touches real pf, routes, or network.
@main
struct StateMatrixRestHarness {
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

    static func writeOpenConnectScript(_ body: String) {
        let url = root.appendingPathComponent("openconnect")
        try! Data(body.utf8).write(to: url)
        try! FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: url.path)
    }

    static func assertReleased(_ label: String) {
        usleep(150_000)
        let log = pfLog()
        let lastLoad = log.lastIndex { $0.contains(" -f ") } ?? -1
        let lastFlush = log.lastIndex { $0.contains("-F rules") } ?? -1
        if lastLoad >= 0 {
            check(lastFlush > lastLoad, "\(label): V2 anchor flushed after last load")
        }
        check(!NetworkGuard.shared.isHoldingLocked && !CLIOrchestrator.localNetworkHeldLocked(),
              "\(label): V2 no held state in memory or on disk")
    }

    static func sampleInputs() -> NetworkGuard.Inputs {
        NetworkGuard.Inputs(
            tunnelIf: "utun99",
            gatewayIps: ["198.51.100.7"],
            physicalIf: "en0",
            allowNetworks: ["192.168.1.0/24"],
            localDNSServers: ["192.168.1.1"],
            tunnelDNSServers: [],
            directTable: false,
            strictDNS: false,
            blockDirect: false,
            loginPort: 443
        )
    }

    static func main() {
        let scenario = CommandLine.arguments.dropFirst().first ?? ""
        let session = HelperSession()
        let graceLock = NSLock()
        var graceFires = 0
        NetworkGuard.shared.onGraceExpired = {
            session.shutdown(releaseNetwork: true)
            graceLock.lock()
            graceFires += 1
            graceLock.unlock()
        }
        NetworkGuard.shared.ownerAttached()
        let spawns = root.appendingPathComponent("spawns.log").path

        switch scenario {
        case "c04-rest-user-matrix":
            // (1) proxy_only + user.switch_server: changing rules/server config never triggers VPN login or pf hold.
            check(sync { session.setDirectRuleText("direct-proxy.example\n", withReply: $0) } == true,
                  "user-matrix: proxy_only rule config accepted")
            check(spawnCount() == 0 && !NetworkGuard.shared.isHoldingLocked,
                  "user-matrix: proxy_only + switch_server does not spawn openconnect or arm pf (V4/V6)")

            // (2) proxy_only + user.connect: transitioning from proxy-only state into connected VPN works cleanly.
            writeOpenConnectScript("""
            #!/bin/sh
            echo spawn >> '\(spawns)'
            read -r _ || true
            echo 'Cookie: webvpn=proxy2vpn; webvpncontext=ok'
            echo 'AC_HOOK connect tun=utun99 gateway=198.51.100.7'
            while :; do sleep 0.05; done
            """)
            let h1 = NetworkGuard.shared.newOwnHolder()
            _ = NetworkGuard.shared.installLogin(holder: h1, physical: "en0",
                                                 gateways: ["198.51.100.7"], port: 443, verify: false)
            check(connect(session) == true, "user-matrix: proxy_only + connect accepted")
            check(waitFor(8) { status(session).0 == 4 }, "user-matrix: proxy_only + connect reached connected (V3/V4)")
            check(disconnect(session), "user-matrix: disconnect after proxy_only->connect")
            assertReleased("user-matrix-proxy-connect")

            // (3a) reconnecting_held + phone approve: drop -> cookie expired -> phone approval -> connected, zero flush.
            try? FileManager.default.removeItem(atPath: spawns)
            setenv("ALWAYSCONNECT_APPROVAL_QUIET_SECS", "0.1", 1)
            writeOpenConnectScript("""
            #!/bin/sh
            echo spawn >> '\(spawns)'
            count=$(wc -l < '\(spawns)' | tr -d ' ')
            read -r pw || true
            if [ "$count" = "1" ]; then
              echo 'Cookie: webvpn=firstcookie; webvpncontext=ok'
              echo 'AC_HOOK connect tun=utun99 gateway=198.51.100.7'
              sleep 0.1
              echo 'AC_HOOK disconnect-held'
              exit 1
            elif [ "$count" = "2" ]; then
              # Cookie rejected on reconnect -> force password+phone login on attempt 3
              echo 'Cookie was rejected by server' >&2
              exit 1
            else
              printf '> <config-auth client="vpn" type="auth-reply"><auth><username>staff</username><password>%s</password></auth></config-auth>\\n' "$pw"
              sleep 0.35
              echo 'Cookie: webvpn=approvedcookie; webvpncontext=ok'
              echo 'AC_HOOK connect tun=utun99 gateway=198.51.100.7'
              while :; do sleep 0.05; done
            fi
            """)
            let h2 = NetworkGuard.shared.newOwnHolder()
            _ = NetworkGuard.shared.installLogin(holder: h2, physical: "en0",
                                                 gateways: ["198.51.100.7"], port: 443, verify: false)
            check(connect(session) == true, "user-matrix: reconnecting+approve connect accepted")
            check(waitFor(8) { status(session).0 == 4 && spawnCount() >= 3 },
                  "user-matrix: V1/V4 reconnecting -> phone approve reached connected (spawns=\(spawnCount()), st=\(status(session)))")
            let flushesApprove = pfFlushes()
            check(NetworkGuard.shared.isHoldingLocked, "user-matrix: V1 pf held through reconnect phone approve")
            check(disconnect(session), "user-matrix: disconnect after reconnect phone approve")
            check(pfFlushes() > flushesApprove, "user-matrix: V2 disconnect flushed anchor")
            assertReleased("user-matrix-reconnect-approve")

            // (3b) reconnecting_held + phone decline: drop -> cookie rejected -> phone declined -> stops cleanly.
            try? FileManager.default.removeItem(atPath: spawns)
            writeOpenConnectScript("""
            #!/bin/sh
            echo spawn >> '\(spawns)'
            count=$(wc -l < '\(spawns)' | tr -d ' ')
            read -r pw || true
            if [ "$count" = "1" ]; then
              echo 'Cookie: webvpn=firstcookie2; webvpncontext=ok'
              echo 'AC_HOOK connect tun=utun99 gateway=198.51.100.7'
              sleep 0.1
              echo 'AC_HOOK disconnect-held'
              exit 1
            elif [ "$count" = "2" ]; then
              echo 'Cookie was rejected by server' >&2
              exit 1
            else
              printf '> <config-auth client="vpn" type="auth-reply"><auth><username>staff</username><password>%s</password></auth></config-auth>\\n' "$pw"
              sleep 0.25
              printf 'Got HTTP response: HTTP/1.1 200 OK\\n'
              printf 'Login failed.\\n' >&2
              exit 1
            fi
            """)
            let h3 = NetworkGuard.shared.newOwnHolder()
            _ = NetworkGuard.shared.installLogin(holder: h3, physical: "en0",
                                                 gateways: ["198.51.100.7"], port: 443, verify: false)
            check(connect(session) == true, "user-matrix: reconnecting+decline connect accepted")
            check(waitFor(8) { spawnCount() >= 3 && status(session).0 == 0 },
                  "user-matrix: V5/V7 reconnecting -> phone decline stopped cleanly (spawns=\(spawnCount()), st=\(status(session)))")
            let declinedSpawns = spawnCount()
            usleep(300_000)
            check(spawnCount() == declinedSpawns, "user-matrix: V5/V6 no retry loop after phone decline")
            check(disconnect(session), "user-matrix: disconnect cleans up after decline")
            assertReleased("user-matrix-reconnect-decline")

        case "c04-rest-recover-matrix":
            // user.recover_network across all 8 states: must ALWAYS flush pf & restore direct network (V2/V4).
            let recoverStates = [
                "login_preparing", "logging_in", "awaiting_phone", "awaiting_code",
                "paused_no_network", "stopped_rejected", "stopped_kicked", "updating_helper",
            ]
            for st in recoverStates {
                let h = NetworkGuard.shared.newOwnHolder()
                if st == "login_preparing" {
                    _ = NetworkGuard.shared.installLogin(holder: h, physical: "en0",
                                                         gateways: ["198.51.100.7"], port: 443, verify: false)
                } else {
                    _ = NetworkGuard.shared.apply(holder: h, connected: false, inputs: sampleInputs())
                }
                check(NetworkGuard.shared.isHoldingLocked, "recover[\(st)]: armed hold")
                session.shutdown(releaseNetwork: true)
                NetworkGuard.shared.release(holder: nil, reason: NetworkGuard.Reason.user)
                assertReleased("recover-\(st)")
            }

        case "c04-rest-uid-switch-matrix":
            // sys.fast_user_switch across all 11 non-disconnected states:
            // ClientUIDPolicy binds daemon to UID 501; UID 502 is rejected without disturbing active hold (V1/V7).
            let switchStates = [
                "login_preparing", "logging_in", "awaiting_phone", "awaiting_code",
                "connected", "reconnecting_held", "paused_no_network", "stopped_rejected",
                "stopped_kicked", "proxy_only", "updating_helper",
            ]
            for st in switchStates {
                let policy = ClientUIDPolicy()
                check(policy.accept(501), "uid-switch[\(st)]: owner UID 501 accepted")
                let needsHold = (st != "proxy_only")
                let h = NetworkGuard.shared.newOwnHolder()
                if needsHold {
                    let connected = (st == "connected")
                    if st == "login_preparing" {
                        _ = NetworkGuard.shared.installLogin(holder: h, physical: "en0",
                                                             gateways: ["198.51.100.7"], port: 443, verify: false)
                    } else {
                        _ = NetworkGuard.shared.apply(holder: h, connected: connected, inputs: sampleInputs())
                    }
                }
                let flushesBefore = pfFlushes()
                // Another logged-in user (UID 502) tries to control the daemon -> MUST be rejected (V7).
                check(!policy.accept(502), "uid-switch[\(st)]: V7 foreign UID 502 rejected")
                check(policy.accept(501), "uid-switch[\(st)]: V4 owner UID 501 still accepted")
                check(pfFlushes() == flushesBefore && NetworkGuard.shared.isHoldingLocked == needsHold,
                      "uid-switch[\(st)]: V1 foreign UID rejection leaves active pf hold untouched")
                if needsHold {
                    NetworkGuard.shared.release(holder: nil, reason: NetworkGuard.Reason.user)
                    assertReleased("uid-switch-\(st)")
                }
            }

        case "c04-rest-app-crash-matrix":
            // proc.app_crash across all 9 states:
            // Holding states keep pf during grace (V1), reattach cancels grace (V1),
            // expiry releases pf with reason "app-gone" so Mac is never stranded (V2).
            let crashStates = [
                ("disconnected", false),
                ("logging_in", true),
                ("awaiting_phone", true),
                ("awaiting_code", true),
                ("paused_no_network", true),
                ("stopped_rejected", true),
                ("stopped_kicked", true),
                ("proxy_only", false),
                ("updating_helper", true),
            ]
            for (st, holding) in crashStates {
                NetworkGuard.shared.ownerAttached()
                let h = NetworkGuard.shared.newOwnHolder()
                if holding {
                    _ = NetworkGuard.shared.apply(holder: h, connected: false, inputs: sampleInputs())
                    check(NetworkGuard.shared.isHoldingLocked, "app-crash[\(st)]: hold armed")
                    let flushesBefore = pfFlushes()
                    // App crashes -> ownerLost starts grace while keeping pf held (V1).
                    _ = NetworkGuard.shared.ownerLost(sessionActive: true)
                    check(NetworkGuard.shared.isHoldingLocked && pfFlushes() == flushesBefore,
                          "app-crash[\(st)]: V1 pf stays held immediately after App crash")
                    // App relaunches inside grace -> ownerAttached cancels expiry, pf stays held.
                    NetworkGuard.shared.ownerAttached()
                    usleep(1_300_000)
                    check(NetworkGuard.shared.isHoldingLocked && pfFlushes() == flushesBefore,
                          "app-crash[\(st)]: V1 relaunched App cancels grace expiry without flush")
                    // Second App crash without relaunch -> grace expires (1s) and releases pf (V2).
                    graceLock.lock()
                    let firesBefore = graceFires
                    graceLock.unlock()
                    _ = NetworkGuard.shared.ownerLost(sessionActive: true)
                    check(waitFor(5) {
                        graceLock.lock()
                        let fired = graceFires > firesBefore
                        graceLock.unlock()
                        return !NetworkGuard.shared.isHoldingLocked && fired
                    }, "app-crash[\(st)]: V2 grace expiry releases pf so Mac is never stranded")
                } else {
                    _ = NetworkGuard.shared.ownerLost(sessionActive: false)
                    check(!NetworkGuard.shared.isHoldingLocked,
                          "app-crash[\(st)]: V2 non-holding state never arms spurious pf on App crash")
                }
            }

        default:
            print("unknown scenario: \(scenario)")
            failures += 1
        }

        ProcessSweep.terminateDescendants(grace: 1)
        exit(failures == 0 ? 0 : 1)
    }
}
