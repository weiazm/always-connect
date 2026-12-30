import Darwin
import Foundation

@_silgen_name("ac_test_set_tool_root")
private func ac_test_set_tool_root(_ path: UnsafePointer<CChar>) -> UInt32

@_silgen_name("ac_managed_proxy_set_binary")
private func ac_fault_managed_proxy_set_binary(
    _ path: UnsafePointer<CChar>,
    _ verifier: (@convention(c) (UnsafePointer<CChar>?) -> Bool)?,
    _ testMode: UInt32
)

@_silgen_name("ac_managed_proxy_stop_all")
private func ac_fault_managed_proxy_stop_all()

// Full-loop C-01 (slow route/scutil/proxy/gateway) + C-02 + C-03 fault-injection
// and crash-recovery harness (DESIGN §145.2).
// Built ONLY against `cargo build --features test-stubs` and explicitly calls
// `ac_test_set_tool_root` so production App/Helper/CLI binaries never include
// or honor test tool overrides.
@main
struct FaultInjectionHarness {
    static let root = URL(fileURLWithPath: ProcessInfo.processInfo.environment["ALWAYSCONNECT_TEST_ROOT"]!)
    static var failures = 0

    static func check(_ ok: Bool, _ what: String) {
        print((ok ? "ok   " : "FAIL ") + what)
        if !ok { failures += 1 }
    }

    static func sync<T>(_ body: (@escaping (T) -> Void) -> Void) -> T? {
        let done = DispatchSemaphore(value: 0)
        var value: T?
        body { value = $0; done.signal() }
        return done.wait(timeout: .now() + 8) == .timedOut ? nil : value
    }

    static func waitFor(_ seconds: TimeInterval, _ condition: () -> Bool) -> Bool {
        let deadline = Date().addingTimeInterval(seconds)
        while Date() < deadline {
            if condition() { return true }
            usleep(50_000)
        }
        return condition()
    }

    static func status(_ s: HelperSession) -> Int {
        sync { reply in s.getStatus { state, _ in reply(state) } } ?? -1
    }

    static func disconnect(_ s: HelperSession) -> Bool {
        sync { (reply: @escaping (Bool) -> Void) in s.disconnect { reply(true) } } ?? false
    }

    static func runProcess(_ executable: String, args: [String], env: [String: String]) -> Int32 {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: executable)
        p.arguments = args
        p.environment = env
        do {
            try p.run()
            p.waitUntilExit()
            return p.terminationStatus
        } catch {
            return -1
        }
    }

    static func installPatchedVpncScript(in supportDir: URL) -> URL {
        let scriptURL = supportDir.appendingPathComponent("fault-vpnc.sh")
        let helperPath = root.appendingPathComponent("route-helper").path
        let patched = VpncScript.text.replacingOccurrences(
            of: "ROUTE_HELPER=/Library/PrivilegedHelperTools/com.alwaysconnect.app.helper",
            with: "ROUTE_HELPER=\(helperPath)"
        )
        try? FileManager.default.createDirectory(at: supportDir, withIntermediateDirectories: true)
        try? patched.write(to: scriptURL, atomically: true, encoding: .utf8)
        try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: scriptURL.path)
        return scriptURL
    }

    static func applyConcurrentAction(_ action: String, session: HelperSession) {
        switch action {
        case "status":
            let t0 = Date()
            let st = status(session)
            let dt = Date().timeIntervalSince(t0)
            check(st >= 0 && dt < 1.0, "status responsive under slow command (\(String(format: "%.3f", dt))s)")
        case "disconnect":
            let d0 = Date()
            check(disconnect(session), "concurrent disconnect replied")
            let cleared = waitFor(5) { !NetworkGuard.shared.isHoldingLocked }
            let dt = Date().timeIntervalSince(d0)
            check(cleared && dt < 5.0, "concurrent disconnect restored direct within 5s (\(String(format: "%.3f", dt))s)")
        case "connect-same":
            _ = sync { reply in
                session.connect(server: "vpn.example.test", group: "", username: "u", password: "p", withReply: reply)
            }
        case "connect-switch":
            _ = sync { reply in
                session.connect(server: "vpn-b.example.test", group: "GroupB", username: "u", password: "p", withReply: reply)
            }
        case "drop-off":
            let d0 = Date()
            check(sync { session.setDropProtection(false, withReply: $0) } == true, "concurrent drop-off replied")
            let cleared = waitFor(5) { !NetworkGuard.shared.isHoldingLocked }
            let dt = Date().timeIntervalSince(d0)
            check(cleared && dt < 5.0, "concurrent drop-off restored direct within 5s (\(String(format: "%.3f", dt))s)")
        case "drop-on":
            check(sync { session.setDropProtection(true, withReply: $0) } == true, "concurrent drop-on replied")
        case "proxy-only-on":
            _ = sync { (reply: @escaping (Bool) -> Void) in session.setProxyOnly(true) { ok, _ in reply(ok) } }
        case "proxy-only-off":
            _ = sync { (reply: @escaping (Bool) -> Void) in session.setProxyOnly(false) { ok, _ in reply(ok) } }
        case "allow-networks":
            check(sync { session.updateAllowNetworks(["192.168.55.0/24"], withReply: $0) } == true, "concurrent allow-networks replied")
        case "direct-rules":
            check(sync { session.setDirectRuleText("full:other.example\ndirectnet:198.51.100.0/24", withReply: $0) } == true, "concurrent direct-rules replied")
        case "network-change":
            session.engine?.notifyNetworkChanged()
        case "system-wake":
            session.engine?.notifySystemWake()
        default:
            check(false, "unknown action \(action)")
        }
    }

    static func waitSlowEntered(timeout: TimeInterval = 3.0) {
        let enteredLog = root.appendingPathComponent("stub-entered.log")
        _ = waitFor(timeout) {
            ((try? String(contentsOf: enteredLog, encoding: .utf8)) ?? "").contains("slow")
        }
    }

    static func main() {
        signal(SIGPIPE, SIG_IGN)
        let args = Array(CommandLine.arguments.dropFirst())
        let flow = args.first ?? "connect-disconnect"
        let supportDir = root.appendingPathComponent("support")
        try? FileManager.default.createDirectory(at: supportDir, withIntermediateDirectories: true)

        // Write our PID so kill_before / kill_after stubs target this exact process.
        try? "\(getpid())\n".write(to: root.appendingPathComponent("helper.pid"), atomically: true, encoding: .utf8)

        // Explicitly opt in to the scratch tool root (compiled only under --features test-stubs).
        let armed = ac_test_set_tool_root(root.path) == 1
        check(armed, "ac_test_set_tool_root armed")

        // Point managed proxy engine to our unified stub (testMode=1).
        let proxyStub = root.appendingPathComponent("managed-proxy").path
        if FileManager.default.isExecutableFile(atPath: proxyStub) {
            ac_fault_managed_proxy_set_binary(proxyStub, nil, 1)
        }

        let session = HelperSession()
        NetworkGuard.shared.onGraceExpired = {
            session.releaseEverything(reason: NetworkGuard.Reason.appGone)
        }

        let managedRules = "full:direct.example\nproxy:0 trojan primary.example 443 auth=pw0 sni=primary.example\nvia:0:full:site.example"

        switch flow {
        case "connect-disconnect":
            session.harnessOwner(attached: true)
            _ = sync { session.setDirectRuleText("full:direct.example\ndirectnet:203.0.113.0/24", withReply: $0) }
            _ = sync { session.updateAllowNetworks(["192.168.0.0/16"], withReply: $0) }
            let connected = sync { reply in
                session.connect(server: "vpn.example.test", group: "", username: "u", password: "p", withReply: reply)
            } ?? false
            if connected {
                _ = waitFor(5) { status(session) == 4 && NetworkGuard.shared.isHoldingLocked }
            }
            _ = sync { session.updateAllowNetworks(["192.168.20.0/24"], withReply: $0) }
            let t0 = Date()
            let st = status(session)
            let statusElapsed = Date().timeIntervalSince(t0)
            check(st >= 0 && statusElapsed < 1.0, "status responsive (\(String(format: "%.3f", statusElapsed))s)")
            let d0 = Date()
            check(disconnect(session), "disconnect replied")
            _ = waitFor(5) { !NetworkGuard.shared.isHoldingLocked }
            let dElapsed = Date().timeIntervalSince(d0)
            check(dElapsed < 5.0, "disconnect completed within 5s (\(String(format: "%.3f", dElapsed))s)")

        case "routes-direct-lifecycle":
            // Exercises real VpncScript + DirectRoutes (noRoutes: false) against the
            // stateful fake IPv4 route table, fake netstat, fake ifconfig & fake scutil.
            let script = installPatchedVpncScript(in: supportDir)
            var env = ProcessInfo.processInfo.environment
            env["PATH"] = "\(root.path):\(env["PATH"] ?? "/usr/bin:/bin")"
            env.removeValue(forKey: "ALWAYSCONNECT_NO_ROUTES")
            env["TUNDEV"] = "utun99"
            env["VPNGATEWAY"] = "198.51.100.7"
            env["INTERNAL_IP4_ADDRESS"] = "10.9.0.2"
            env["INTERNAL_IP4_DNS"] = "10.9.0.53"
            let manualFlag = supportDir.appendingPathComponent("manual-disconnect")
            env["ALWAYSCONNECT_MANUAL_FLAG_PATH"] = manualFlag.path

            let rcConnect = runProcess("/bin/sh", args: [script.path, "connect"], env: env)
            let routes = DirectRoutes(supportDir: supportDir, noRoutes: false)
            routes.add(["203.0.113.20", "203.0.113.0/24"], via: "192.0.2.1")
            routes.repoint(to: "192.0.2.254")
            routes.removeAll()
            try? "1\n".write(to: manualFlag, atomically: true, encoding: .utf8)
            let rcRestore = runProcess("/bin/sh", args: [script.path, "restore"], env: env)
            print("routes-direct-lifecycle rcConnect=\(rcConnect) rcRestore=\(rcRestore)")

        case "drop-toggle":
            session.harnessOwner(attached: true)
            _ = sync { session.updateAllowNetworks(["192.168.0.0/16"], withReply: $0) }
            let connected = sync { reply in
                session.connect(server: "vpn.example.test", group: "", username: "u", password: "p", withReply: reply)
            } ?? false
            if connected {
                _ = waitFor(5) { status(session) == 4 && NetworkGuard.shared.isHoldingLocked }
            }
            _ = sync { session.setDropProtection(false, withReply: $0) }
            _ = sync { session.setDropProtection(true, withReply: $0) }
            _ = waitFor(2) { NetworkGuard.shared.isHoldingLocked }
            let d0 = Date()
            check(disconnect(session), "disconnect replied")
            _ = waitFor(5) { !NetworkGuard.shared.isHoldingLocked }
            check(Date().timeIntervalSince(d0) < 5.0, "disconnect completed within 5s")

        case "proxy-only-lifecycle":
            // Exercises ProxyOnlySession + real managed-proxy stub spawn via startProxyProbe + status.
            session.harnessOwner(attached: true)
            _ = sync { session.setDirectRuleText(managedRules, withReply: $0) }
            _ = sync { (reply: @escaping (Bool) -> Void) in
                session.setProxyOnly(true) { ok, _ in reply(ok) }
            }
            let probeTicket: UInt64 = sync { reply in
                session.startProxyProbe("proxy:0 trojan primary.example 443 auth=pw0 sni=primary.example",
                                        rules: managedRules) { ticket, _ in reply(ticket) }
            } ?? 0
            if probeTicket != 0 {
                _ = waitFor(4) {
                    sync { reply in session.getProxyProbeResult(probeTicket) { done, _ in reply(done) } } ?? false
                }
            }
            let t0 = Date()
            let st = status(session)
            check(st >= 0 && Date().timeIntervalSince(t0) < 1.0, "proxy-only status responsive (<1s)")
            _ = sync { (reply: @escaping (Bool) -> Void) in
                session.setProxyOnly(false) { ok, _ in reply(ok) }
            }
            ac_fault_managed_proxy_stop_all()
            check(disconnect(session), "proxy-only disconnect replied")

        case "c01-overlap":
            // Table-driven C-01 slow wait overlap:
            //   args[1] = phase (slow-route-add | slow-route-change | slow-route-delete |
            //                    slow-scutil-set | slow-scutil-remove |
            //                    slow-proxy-start | slow-gateway-connect | slow-gateway-stop)
            //   args[2] = concurrent action
            let phase = args.count > 1 ? args[1] : "slow-gateway-connect"
            let action = args.count > 2 ? args[2] : "status"
            session.harnessOwner(attached: true)
            _ = sync { session.setDirectRuleText("full:direct.example\ndirectnet:203.0.113.0/24", withReply: $0) }
            _ = sync { session.updateAllowNetworks(["192.168.0.0/16"], withReply: $0) }

            let bgDone = DispatchSemaphore(value: 0)
            switch phase {
            case "slow-route-add", "slow-route-change", "slow-route-delete":
                check(sync { reply in
                    session.connect(server: "vpn.example.test", group: "", username: "u", password: "p", withReply: reply)
                } == true && waitFor(8) { status(session) == 4 && NetworkGuard.shared.isHoldingLocked }, "connected before slow-route")
                let routes = DirectRoutes(supportDir: supportDir, noRoutes: false)
                if phase == "slow-route-change" || phase == "slow-route-delete" {
                    routes.add(["203.0.113.20"], via: "192.0.2.1")
                }
                DispatchQueue.global(qos: .userInitiated).async {
                    if phase == "slow-route-add" {
                        routes.add(["203.0.113.20"], via: "192.0.2.1")
                    } else if phase == "slow-route-change" {
                        routes.repoint(to: "192.0.2.254")
                    } else {
                        routes.removeAll()
                    }
                    bgDone.signal()
                }
                waitSlowEntered()
                applyConcurrentAction(action, session: session)
                _ = bgDone.wait(timeout: .now() + 8)
                routes.removeAll()

            case "slow-scutil-set", "slow-scutil-remove":
                let script = installPatchedVpncScript(in: supportDir)
                var env = ProcessInfo.processInfo.environment
                env["PATH"] = "\(root.path):\(env["PATH"] ?? "/usr/bin:/bin")"
                env.removeValue(forKey: "ALWAYSCONNECT_NO_ROUTES")
                env["TUNDEV"] = "utun99"
                env["VPNGATEWAY"] = "198.51.100.7"
                env["INTERNAL_IP4_ADDRESS"] = "10.9.0.2"
                env["INTERNAL_IP4_DNS"] = "10.9.0.53"
                let manualFlag = supportDir.appendingPathComponent("manual-disconnect")
                env["ALWAYSCONNECT_MANUAL_FLAG_PATH"] = manualFlag.path
                check(sync { reply in
                    session.connect(server: "vpn.example.test", group: "", username: "u", password: "p", withReply: reply)
                } == true && waitFor(8) { status(session) == 4 && NetworkGuard.shared.isHoldingLocked }, "connected before slow-scutil")
                if phase == "slow-scutil-remove" {
                    _ = runProcess("/bin/sh", args: [script.path, "connect"], env: env)
                }
                DispatchQueue.global(qos: .userInitiated).async {
                    if phase == "slow-scutil-set" {
                        _ = runProcess("/bin/sh", args: [script.path, "connect"], env: env)
                    } else {
                        _ = runProcess("/bin/sh", args: [script.path, "restore"], env: env)
                    }
                    bgDone.signal()
                }
                waitSlowEntered()
                applyConcurrentAction(action, session: session)
                _ = bgDone.wait(timeout: .now() + 8)
                _ = runProcess("/bin/sh", args: [script.path, "restore"], env: env)

            case "slow-proxy-start":
                _ = sync { session.setDirectRuleText(managedRules, withReply: $0) }
                DispatchQueue.global(qos: .userInitiated).async {
                    let ticket: UInt64 = sync { reply in
                        session.startProxyProbe("proxy:0 trojan primary.example 443 auth=pw0 sni=primary.example",
                                                rules: managedRules) { t, _ in reply(t) }
                    } ?? 0
                    if ticket != 0 {
                        _ = waitFor(5) {
                            sync { reply in session.getProxyProbeResult(ticket) { done, _ in reply(done) } } ?? false
                        }
                    }
                    bgDone.signal()
                }
                waitSlowEntered()
                applyConcurrentAction(action, session: session)
                _ = bgDone.wait(timeout: .now() + 8)
                _ = sync { (reply: @escaping (Bool) -> Void) in session.setProxyOnly(false) { ok, _ in reply(ok) } }
                ac_fault_managed_proxy_stop_all()

            case "slow-gateway-connect":
                session.connect(server: "vpn.example.test", group: "", username: "u", password: "p") { _ in
                    bgDone.signal()
                }
                waitSlowEntered()
                applyConcurrentAction(action, session: session)
                _ = bgDone.wait(timeout: .now() + 8)

            case "slow-gateway-stop":
                setenv("FAKE_STOP_DELAY", "0.55", 1)
                defer { unsetenv("FAKE_STOP_DELAY") }
                check(sync { reply in
                    session.connect(server: "vpn.example.test", group: "", username: "u", password: "p", withReply: reply)
                } == true && waitFor(8) { status(session) == 4 && NetworkGuard.shared.isHoldingLocked }, "connected before slow-gateway-stop")
                session.disconnect { bgDone.signal() }
                usleep(60_000)
                applyConcurrentAction(action, session: session)
                _ = bgDone.wait(timeout: .now() + 8)
                if action == "connect-same" || action == "connect-switch" {
                    check(waitFor(8) { status(session) == 4 && NetworkGuard.shared.isHoldingLocked },
                          "slow-gateway-stop x \(action) converged to connected with PF held")
                    usleep(650_000)
                    check(status(session) == 4 && NetworkGuard.shared.isHoldingLocked,
                          "slow-gateway-stop x \(action) stayed connected after old stop finished")
                }

            default:
                check(false, "unknown c01 phase \(phase)")
            }

            // Always verify responsiveness + clean disconnect at end of cell.
            let st0 = Date()
            let stFinal = status(session)
            check(stFinal >= 0 && Date().timeIntervalSince(st0) < 1.0, "final status < 1s")
            let d0 = Date()
            check(disconnect(session), "final disconnect replied")
            let cleared = waitFor(5) { !NetworkGuard.shared.isHoldingLocked }
            check(cleared && Date().timeIntervalSince(d0) < 5.0, "final disconnect released PF within 5s")
            ac_fault_managed_proxy_stop_all()

        case "recover-after-crash":
            // C-03: fresh helper startup after SIGKILL mid-command or mid-write.
            let guardFile = supportDir.appendingPathComponent("guard.json")
            let hadGuardOnDisk = FileManager.default.fileExists(atPath: guardFile.path)
            let prevBootMatch: Bool = {
                guard let data = try? Data(contentsOf: guardFile),
                      let text = String(data: data, encoding: .utf8),
                      let boot = BootSession.id else { return false }
                return text.contains(boot) && text.contains("\"holder\"")
            }()
            NetworkGuard.shared.adoptAtStart()
            _ = DirectRoutes.undoAtStart(supportDir: supportDir, noRoutes: false)
            if hadGuardOnDisk && prevBootMatch {
                check(NetworkGuard.shared.isHoldingLocked,
                      "C-03 restart adopted existing guard.json hold without leak")
            }
            let t0 = Date()
            let st = status(session)
            check(st >= 0 && Date().timeIntervalSince(t0) < 1.0,
                  "C-03 status responsive after crash restart")
            let d0 = Date()
            check(disconnect(session), "C-03 disconnect replied after crash restart")
            let cleared = waitFor(5) { !NetworkGuard.shared.isHoldingLocked }
            check(cleared && Date().timeIntervalSince(d0) < 5.0,
                  "C-03 user never trapped: direct network restored within 5s")
            let helperBin = root.appendingPathComponent("route-helper").path
            if FileManager.default.isExecutableFile(atPath: helperBin) {
                var env = ProcessInfo.processInfo.environment
                env["ALWAYSCONNECT_TEST_ROOT"] = root.path
                _ = runProcess(helperBin, args: ["routes", "restore"], env: env)
            }
            ac_fault_managed_proxy_stop_all()

        default:
            print("unknown flow: \(flow)")
            failures += 1
        }

        ProcessSweep.terminateDescendants(grace: 1)
        exit(failures == 0 ? 0 : 1)
    }
}
