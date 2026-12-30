import Darwin
import Foundation

@_silgen_name("ac_test_set_tool_root")
private func ac_test_set_tool_root(_ path: UnsafePointer<CChar>) -> UInt32

// Full-loop C-02 / C-03 fault-injection & crash-recovery harness (DESIGN §145.2).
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

    static func main() {
        signal(SIGPIPE, SIG_IGN)
        let flow = CommandLine.arguments.dropFirst().first ?? "connect-disconnect"
        let supportDir = root.appendingPathComponent("support")
        try? FileManager.default.createDirectory(at: supportDir, withIntermediateDirectories: true)

        // Write our PID so kill_before / kill_after stubs target this exact process.
        try? "\(getpid())\n".write(to: root.appendingPathComponent("helper.pid"), atomically: true, encoding: .utf8)

        // Explicitly opt in to the scratch tool root (compiled only under --features test-stubs).
        let armed = ac_test_set_tool_root(root.path) == 1
        check(armed, "ac_test_set_tool_root armed")

        let relaunchLog = root.appendingPathComponent("relaunch.log")
        let session = HelperSession(relauncher: AppRelauncher { _ in
            let line = "relaunch\n"
            if let h = try? FileHandle(forWritingTo: relaunchLog) {
                h.seekToEndOfFile(); h.write(Data(line.utf8)); try? h.close()
            } else {
                try? line.write(to: relaunchLog, atomically: true, encoding: .utf8)
            }
        })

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
            // In baseline (no fault) both exit 0; in fault injection either may fail
            // cleanly without hanging, and recovery cleans everything up.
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
            // Exercises ProxyOnlySession scutil DNS setup/teardown + status responsiveness.
            session.harnessOwner(attached: true)
            _ = sync { session.setDirectRuleText("proxy:a.example,socks5://127.0.0.1:1080", withReply: $0) }
            _ = sync { (reply: @escaping (Bool) -> Void) in
                session.setProxyOnly(true) { ok, _ in reply(ok) }
            }
            let t0 = Date()
            let st = status(session)
            check(st >= 0 && Date().timeIntervalSince(t0) < 1.0, "proxy-only status responsive (<1s)")
            _ = sync { (reply: @escaping (Bool) -> Void) in
                session.setProxyOnly(false) { ok, _ in reply(ok) }
            }
            check(disconnect(session), "proxy-only disconnect replied")

        case "slow-overlap-check":
            // C-01 non-pfctl slow wait overlap: runs a flow while a slow stub
            // (route / scutil / ifconfig / openconnect) is active and verifies
            // concurrent status (<1s) and disconnect (<5s) never deadlock.
            session.harnessOwner(attached: true)
            _ = sync { session.setDirectRuleText("full:direct.example\ndirectnet:203.0.113.0/24", withReply: $0) }
            _ = sync { session.updateAllowNetworks(["192.168.0.0/16"], withReply: $0) }
            let connectDone = DispatchSemaphore(value: 0)
            session.connect(server: "vpn.example.test", group: "", username: "u", password: "p") { _ in
                connectDone.signal()
            }
            // Wait briefly for the slow stub to enter, then overlap status + drop-off + disconnect.
            let enteredLog = root.appendingPathComponent("stub-entered.log")
            _ = waitFor(3) {
                ((try? String(contentsOf: enteredLog, encoding: .utf8)) ?? "").contains("slow")
            }
            let t0 = Date()
            let st = status(session)
            let statusElapsed = Date().timeIntervalSince(t0)
            check(st >= 0 && statusElapsed < 1.0, "C-01 slow-stub status responsive (\(String(format: "%.3f", statusElapsed))s)")
            let d0 = Date()
            check(disconnect(session), "C-01 slow-stub disconnect replied")
            let cleared = waitFor(5) { !NetworkGuard.shared.isHoldingLocked }
            let dElapsed = Date().timeIntervalSince(d0)
            check(cleared && dElapsed < 5.0, "C-01 slow-stub disconnect restored direct within 5s (\(String(format: "%.3f", dElapsed))s)")
            _ = connectDone.wait(timeout: .now() + 5)

        case "recover-after-crash":
            // C-03: fresh helper startup after SIGKILL mid-command.
            let guardFile = supportDir.appendingPathComponent("guard.json")
            let hadGuardOnDisk = FileManager.default.fileExists(atPath: guardFile.path)
            let prevBootMatch: Bool = {
                guard let data = try? Data(contentsOf: guardFile),
                      let text = String(data: data, encoding: .utf8),
                      let boot = BootSession.id else { return false }
                return text.contains(boot)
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
            // Also clean any fake tunnel route-ledger left by VpncScript.
            let helperBin = root.appendingPathComponent("route-helper").path
            if FileManager.default.isExecutableFile(atPath: helperBin) {
                var env = ProcessInfo.processInfo.environment
                env["ALWAYSCONNECT_TEST_ROOT"] = root.path
                _ = runProcess(helperBin, args: ["routes", "restore"], env: env)
            }

        default:
            print("unknown flow: \(flow)")
            failures += 1
        }

        ProcessSweep.terminateDescendants(grace: 1)
        exit(failures == 0 ? 0 : 1)
    }
}
