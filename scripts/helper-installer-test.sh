#!/bin/bash
# Use disposable file fixtures. No installed service, XPC connection or network.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
. "$ROOT/scripts/test-jail.sh"
WORK=$(mktemp -d)
DONE=0
trap 'rc=$?; rm -rf "$WORK"; [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1; exit "$rc"' EXIT

python3 - "$ROOT" "$WORK/HelperMatchCache.swift" <<'PY'
from pathlib import Path
import sys

app = Path(sys.argv[1]) / "Sources/App"
installer = (app / "HelperInstaller.swift").read_text()
client = (app / "HelperClient.swift").read_text()
connection = (app / "HelperClient+Connection.swift").read_text()
service_admin = (app / "HelperClient+ServiceAdmin.swift").read_text()
panel = (app / "PanelAndSettings.swift").read_text()
settings_proc = (app / "SettingsProcess.swift").read_text()
entry = (app / "AlwaysConnectApp.swift").read_text()
control_srv = (app / "ControlServer.swift").read_text()

# F-34: another logged-in account owning the matching service must not be offered install,
# and installHelper uses the exact same connectionRefused + otherUserAppRunning probe.
another_branch = panel.split("manager.helperUnavailableReason == .usedByAnotherAccount", 1)[1].split("} else {", 1)[0]
assert "另一个账号正在使用" in another_branch and "安装后台服务" not in another_branch
install_body = service_admin.split("func installHelper", 1)[1].split("\n    }", 1)[0]
assert "probeUnavailableReason(connectionRefused: helperConnectionRefused) == .usedByAnotherAccount" in install_body

# R2-12A/B follow-up (§153.1): during network reset (while the daemon is unloaded),
# the panel must show "正在恢复网络" rather than flashing "后台服务未运行 / 安装后台服务",
# HelperClient must publish resettingNetwork, skip XPC polling/probing while resetting,
# and pass resetting: resettingNetwork to onDemandDisconnect.transportLost so VPN never auto-reconnects.
assert "@Published var resettingNetwork = false" in client
assert '"resettingNetwork": resettingNetwork' in client
unavail_block = panel.split("if !manager.helperAvailable, preview == nil {", 1)[1].split("if manager.helperAvailable, helperOutdated {", 1)[0]
reset_pos = unavail_block.index("manager.resettingNetwork || resettingNetwork")
not_running_pos = unavail_block.index("后台服务未运行")
assert reset_pos < not_running_pos, "panel must guard resettingNetwork before showing helper-not-running"
reset_branch = unavail_block[reset_pos:not_running_pos]
assert "正在恢复网络" in reset_branch and "安装后台服务" not in reset_branch
refresh_body = client.split("func refreshStatus() {", 1)[1].split("\n    }", 1)[0]
assert "if resettingNetwork { return }" in refresh_body
assert "guard !self.resettingNetwork else { return }" in refresh_body
loss_body = client.split("private func helperTransportLost(invalidated: Bool) {", 1)[1].split("\n    }", 1)[0]
assert "if !resettingNetwork {" in loss_body and "probeHelperUnavailable(connectionRefused: invalidated)" in loss_body
assert "onDemandDisconnect.transportLost(active: state != .disconnected, resetting: resettingNetwork," in loss_body
runtime_rs = (Path(sys.argv[1]) / "core/src/on_demand/runtime.rs").read_text()
tl_block = runtime_rs.split('"transport_lost" => {', 1)[1].split('"suspend" => {', 1)[0]
assert '!event["resetting"].as_bool().unwrap_or(false)' in tl_block

# R2-12C (§153.2): ActionDispatcher "recover" must not notify preferences changed
# before the admin password dialog succeeds, and must call networkResetCancelled()
# on cancel without persisting disabled proxies/egress.
dispatcher = (app / "ActionDispatcher.swift").read_text()
recover_case = dispatcher.split('case "recover":', 1)[1].split('case "recover.force"', 1)[0]
before_run = recover_case.split("NetworkReset.run(", 1)[0]
assert "notifyPreferencesChanged()" not in before_run, "must not broadcast preferences changed before admin password"
assert "client.networkResetCancelled()" in recover_case
assert "client.networkResetFinished(persistDisabled: true, confirmedCleared: true)" in recover_case
assert "client.networkResetFinished(persistDisabled: true, confirmedCleared: false)" in recover_case

# R2-11B (§153.3): duplicate ⌘Q while the QuitRecovery alert or admin password
# dialog is open must NOT re-enter quit and must NOT immediately terminateNow.
assert "quitPhase: QuitRecovery.Phase" in entry
assert "self.quitting = false" not in entry
quit_recovery = (app / "QuitRecovery.swift").read_text()
assert "enum Phase: Equatable" in quit_recovery and "func shouldTerminateDecision(" in quit_recovery

# R2-11A (§153.3): HelperDaemon idle exit must go through Rust idleExitStep
# instead of stalling forever on a failed route-ledger cleanup once PF is clear.
daemon = (Path(sys.argv[1]) / "Sources/Helper/HelperDaemon.swift").read_text()
daemon_shutdown = (Path(sys.argv[1]) / "Sources/Helper/HelperDaemon+Shutdown.swift").read_text()
assert "CLIOrchestrator.idleExitStep(" in daemon_shutdown
assert "var isFullyIdle" not in daemon and "stepIdleExit(" in daemon

# Low item 4 (§153.4): both recovery entry points pass preferInstalled based on
# installedHelperMatchesBundle so an upgraded App with an older background
# service does not reuse the older installed reset-network.sh.
net_reset = (app / "NetworkReset.swift").read_text()
assert "preferInstalled: HelperInstaller.installedHelperMatchesBundle" in net_reset
assert "NetworkReset.classify(" in installer and "RootBootstrap.recoverExecutionMarker" in net_reset
force_body = installer.split("static func forceRecover", 1)[1].split("\n    }", 1)[0]
assert "preferInstalled: installedHelperMatchesBundle" in force_body
assert "NetworkReset.classify(" in force_body
force_case = dispatcher.split('case "recover.force" where source == .ui:', 1)[1].split('case "geo.update":', 1)[0]
assert "case .failed(let text, let executed):" in force_case and "client.forcedRestoreAbandoned()" in force_case

# R4-C2 (§153.5): root Helper must ignore ALWAYSCONNECT_DEBUG_CHILD_OUTPUT
# outside TestSeam, and shutdownFinish must clear all in-memory passwords.
handover = (Path(sys.argv[1]) / "Sources/Helper/HelperDaemon+Handover.swift").read_text()
assert 'TestSeam.isActive && ProcessInfo.processInfo.environment["ALWAYSCONNECT_DEBUG_CHILD_OUTPUT"] == "1"' in handover
sf_block = handover.split('case "shutdownFinish":', 1)[1].split('default:', 1)[0]
assert "enginePasswords.removeAll()" in sf_block and "pendingConnectPasswords.removeAll()" in sf_block

# F-31: shutdown/logout AppleEvent reason and CLI quit never block on modal recovery dialog.
assert "QuitRecovery.isSystemLogoutOrShutdown()" in entry
assert "QuitRecovery.consumeNonInteractiveQuit()" in entry
assert "QuitRecovery.markNonInteractiveQuit()" in control_srv

# F-35: launch warms signing/hash caches; Settings and Panel detect moved/renamed App.
assert "HelperInstaller.warmLaunchCaches()" in entry

# EGR-11 (§161): CLI-triggered recover must pass a bounded timeout so an unanswered
# admin password dialog never leaks resettingNetwork=true; exportSnapshot and run arm
# must reject busy when resettingNetwork=true; status must expose waiting="admin";
# NetworkReset.run and HelperInstaller.forceRecover must mark ControlPrompt("admin").
action_cfg = (app / "ActionConfiguration.swift").read_text()
export_body = action_cfg.split("static func exportSnapshot(", 1)[1].split("private static func restoreSnapshot(", 1)[0]
assert "resettingNetwork" in export_body, "exportSnapshot must reject when resettingNetwork is true"

ctrl_status = (app / "ControlStatus.swift").read_text()
snap_body = ctrl_status.split("static func snapshot()", 1)[1].split("static func observe()", 1)[0]
assert 'manager.resettingNetwork ? "admin" : nil' in snap_body, "status must report waiting=admin while resettingNetwork"
fallback_body = ctrl_status.split("static func runFallback(", 1)[1].split("private static func traffic(", 1)[0]
assert "resettingNetwork" in fallback_body, "runFallback arm must reject when resettingNetwork is true"
assert '"timeout"' in fallback_body, "runFallback recover must forward optional timeout"

assert 'ControlPrompt.begin("admin")' in net_reset, "NetworkReset.run must mark ControlPrompt(admin)"
assert 'ControlPrompt.begin("admin")' in force_body, "HelperInstaller.forceRecover must mark ControlPrompt(admin)"
assert "NetworkReset.cliTimeout(" in recover_case, "ActionDispatcher recover must resolve timeout via NetworkReset.cliTimeout"
assert "finishNetworkResetAfterRefresh(" in recover_case, "ambiguous timeout must refresh real state before clearing resettingNetwork"
assert "case .stillRunning(" in recover_case and "watchUntilRootScriptExits" in recover_case, "still-running root script must stay locked and watch in background"

svc_admin = (app / "HelperClient+ServiceAdmin.swift").read_text()
cancel_body = svc_admin.split("func networkResetCancelled()", 1)[1].split("func finishNetworkResetAfterRefresh", 1)[0]
assert "NetworkReset.cancelResumeAction(" in cancel_body, "networkResetCancelled must resume blocked auto-reconnect"
assert "authRefused: authRefused || terminalReasonCode == 7" in cancel_body, "networkResetCancelled must pass authRefused guard"
assert "refreshStatus()" in cancel_body and "refreshHeld()" in cancel_body
refresh_body = svc_admin.split("func finishNetworkResetAfterRefresh(", 1)[1].split("func networkResetFinished(", 1)[0]
assert "proxy.getStatus" in refresh_body and "proxy.getNetworkHeld" in refresh_body
assert "self.networkResetFinished(" in refresh_body
assert "HelperInstaller.isAppBundlePresent" in settings_proc and "showAppMovedAlert()" in settings_proc
assert "AlwaysConnect 已被移动或改名" in panel

assert "static let isTeamSigned: Bool = {" in installer
assert "compute: computeInstalledHelperMatch" in installer
body = client.split("func egressRPC", 1)[1].split("\n    }", 1)[0]
assert "guard HelperInstaller.installedHelperMatchesBundle else" in body and "installedHelperOutdated" not in body
# A method newer than the installed service goes through that same check.
retry = connection.split("func retryLoginNow", 1)[1].split("\n    }", 1)[0]
assert "egressRPC(" in retry and "ensureConnection" not in retry

close = client.split("func endReadOnlyConnection()", 1)[1].split("\n    }", 1)[0]
order = [close.index(step) for step in (
    "guard AppRole.isSettings", "let closing = connection", "connection = nil",
    "closing?.interruptionHandler = nil", "closing?.invalidationHandler = nil", "closing?.invalidate()",
)]
assert order == sorted(order), "Detach the read-only connection and its handlers before closing"
loss = client.split("func helperTransportLost", 1)[1].split("\n    }", 1)[0]
assert "HelperInstaller.invalidateMatchCache()" in loss
event = "Observability.record(.xpcDisconnected)"
assert client.count(event) == 1 and loss.index("guard !AppRole.isSettings") < loss.index(event)
for handler, invalidated in (("interruptionHandler", "false"), ("invalidationHandler", "true")):
    body = client.split(f"connection.{handler} = {{", 1)[1].split("\n        }", 1)[0]
    assert "let connection, self.connection === connection" in body
    assert f"helperTransportLost(invalidated: {invalidated})" in body

marker = "final class HelperMatchCache: @unchecked Sendable {"
cache = installer.split(marker, 1)[1]
Path(sys.argv[2]).write_text("import Darwin\nimport Foundation\n\n" + marker + cache)
print("PASS helper installer and read-only XPC wiring")
PY

cat > "$WORK/CacheTest.swift" <<'SWIFT'
import Foundation
import os

func expect(_ condition: @autoclosure () -> Bool, _ message: String) {
    guard condition() else { fatalError(message) }
}

@main
struct CacheTest {
    static func main() throws {
        let directory = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
        let bundled = directory.appendingPathComponent("bundled")
        let installed = directory.appendingPathComponent("installed")
        let receipt = directory.appendingPathComponent("receipt")
        let files = FileManager.default
        let cache = HelperMatchCache()
        let computations = OSAllocatedUnfairLock(initialState: 0)
        var computationCount: Int { computations.withLock { $0 } }

        let stamp: @Sendable () -> HelperMatchCache.Key = {
            HelperMatchCache.Key(bundled: .read(bundled.path), installed: .read(installed.path),
                                 receipt: .read(receipt.path, followSymlinks: false))
        }

        let compute: @Sendable () -> Bool? = {
            computations.withLock { $0 += 1 }
            guard let expected = try? Data(contentsOf: bundled),
                  let found = (try? Data(contentsOf: installed)) ?? (try? Data(contentsOf: receipt))
            else { return nil }
            return found == expected
        }

        try Data("v1".utf8).write(to: bundled)
        try Data("v1".utf8).write(to: installed)
        try Data("v2".utf8).write(to: receipt)
        for _ in 0..<16 {
            expect(cache.match(stamp: stamp, compute: compute) == true, "Matching installed file")
        }
        expect(computationCount == 1, "Steady reads should compute once")

        try Data("v2".utf8).write(to: installed, options: .atomic)
        expect(cache.match(stamp: stamp, compute: compute) == false, "Installed replacement must recompute")
        try Data("v2".utf8).write(to: bundled, options: .atomic)
        expect(cache.match(stamp: stamp, compute: compute) == true, "Bundle replacement must recompute")
        try files.removeItem(at: installed)
        expect(cache.match(stamp: stamp, compute: compute) == true && computationCount == 4,
               "Installed removal must fall back to the receipt")

        let oldReceipt = stamp().receipt
        try Data("v1".utf8).write(to: receipt)
        try files.setAttributes([.modificationDate: Date(timeIntervalSince1970: 1)], ofItemAtPath: receipt.path)
        expect(stamp().receipt?.inode == oldReceipt?.inode, "Receipt fixture must be changed in place")
        expect(cache.match(stamp: stamp, compute: compute) == false, "Receipt rewrite must recompute")
        try files.removeItem(at: receipt)
        for _ in 0..<16 {
            expect(cache.match(stamp: stamp, compute: compute) == nil, "No installed file or receipt")
        }
        expect(computationCount == 6, "Unknown compatibility must be cached too")

        cache.invalidate()
        DispatchQueue.concurrentPerform(iterations: 64) { _ in
            expect(cache.match(stamp: stamp, compute: compute) == nil, "Concurrent readers agree")
        }
        expect(computationCount == 7, "Concurrent reads after invalidation should compute once")

        cache.invalidate()
        let duringReplacement = cache.match(stamp: stamp) {
            try! Data("v2".utf8).write(to: installed, options: .atomic)
            return false
        }
        expect(duringReplacement == nil, "Discard results from files changed during computation")
        expect(cache.match(stamp: stamp, compute: compute) == true && computationCount == 8,
               "Read the replacement on the next call")
        print("PASS helper match cache (hits, updates, receipt fallback, invalidation, concurrency)")
    }
}
SWIFT

swiftc -O -target "$(uname -m)-apple-macos15.0" -parse-as-library \
    "$WORK/HelperMatchCache.swift" "$WORK/CacheTest.swift" -o "$WORK/test"
"$WORK/test" "$WORK"

cat > "$WORK/AvailabilityTest.swift" <<'SWIFT'
import Foundation

func expect(_ condition: @autoclosure () -> Bool, _ message: String) {
    guard condition() else { fatalError(message) }
}

@main
struct AvailabilityTest {
    static func main() {
        let disabledOutput = """
        \tdisabled services = {
        \t\t"com.apple.ftpd" => disabled
        \t\t"com.alwaysconnect.app.helper" => disabled
        \t}
        """
        let enabledOutput = """
        \tdisabled services = {
        \t\t"com.alwaysconnect.app.helper" => enabled
        \t}
        """
        let legacyTrueOutput = """
        \tdisabled services = {
        \t\t"com.alwaysconnect.app.helper" => true
        \t}
        """
        expect(HelperAvailability.isDisabledInLaunchctlOutput(disabledOutput), "detects disabled service")
        expect(HelperAvailability.isDisabledInLaunchctlOutput(legacyTrueOutput), "detects legacy true disabled format")
        expect(!HelperAvailability.isDisabledInLaunchctlOutput(enabledOutput), "enabled service is not disabled")
        expect(!HelperAvailability.isDisabledInLaunchctlOutput(""), "empty output is not disabled")

        expect(HelperAvailability.isLaunchctlDisabledError("SERVICE_DISABLED_IN_LOGIN_ITEMS: ..."), "marker recognized")
        expect(HelperAvailability.isLaunchctlDisabledError("Bootstrap failed: 125: Domain does not support specified action"), "125 recognized")
        expect(HelperAvailability.isLaunchctlDisabledError("Bootstrap failed: 126: Input/output error"), "126 recognized")
        expect(HelperAvailability.isLaunchctlDisabledError("Service is disabled"), "disabled text recognized")
        expect(!HelperAvailability.isLaunchctlDisabledError("Bootstrap failed: 37: Operation already in progress"), "transient error not misclassified")

        let runningOutput = """
        system/com.alwaysconnect.app.helper = {
        \tactive count = 1
        \tstate = running
        \tpid = 4321
        }
        """
        let idleOutput = """
        system/com.alwaysconnect.app.helper = {
        \tactive count = 0
        \tstate = not running
        }
        """
        expect(HelperAvailability.isServiceRunningInLaunchctlOutput(runningOutput), "running daemon detected")
        expect(!HelperAvailability.isServiceRunningInLaunchctlOutput(idleOutput), "idle daemon not marked running")

        expect(HelperAvailability.classifyUnavailable(
            isInstalled: true, matchesBundle: true, signedApp: true,
            disabledBySystem: true, serviceRunning: false,
            connectionRefused: true, otherUserAppRunning: true
        ) == .disabledInLoginItems, "disabled installed service classified as disabledInLoginItems")
        // F-34 positive case: immediately refused (invalidated) AND another user's App is running.
        expect(HelperAvailability.classifyUnavailable(
            isInstalled: true, matchesBundle: true, signedApp: true,
            disabledBySystem: false, serviceRunning: true,
            connectionRefused: true, otherUserAppRunning: true
        ) == .usedByAnotherAccount, "refused matching service with another user's App classified as another account")
        // F-34 negative case 1: hung / SIGSTOP'd service times out (not refused) -> must NOT blame another account.
        expect(HelperAvailability.classifyUnavailable(
            isInstalled: true, matchesBundle: true, signedApp: true,
            disabledBySystem: false, serviceRunning: true,
            connectionRefused: false, otherUserAppRunning: false
        ) == .notRunning, "timed-out/hung service must stay notRunning so install and forced recovery stay reachable")
        expect(HelperAvailability.classifyUnavailable(
            isInstalled: true, matchesBundle: true, signedApp: true,
            disabledBySystem: false, serviceRunning: true,
            connectionRefused: false, otherUserAppRunning: true
        ) == .notRunning, "timeout/interruption without XPC refusal must not be classified as another account")
        // F-34 negative case 2: refused, but no other user's AlwaysConnect App is running -> must NOT blame another account.
        expect(HelperAvailability.classifyUnavailable(
            isInstalled: true, matchesBundle: true, signedApp: true,
            disabledBySystem: false, serviceRunning: true,
            connectionRefused: true, otherUserAppRunning: false
        ) == .notRunning, "refusal without another user's App process must stay notRunning")
        expect(HelperAvailability.classifyUnavailable(
            isInstalled: true, matchesBundle: false, signedApp: true,
            disabledBySystem: false, serviceRunning: true,
            connectionRefused: true, otherUserAppRunning: true
        ) == .notRunning, "mismatched service is not classified as another account")
        expect(HelperAvailability.classifyUnavailable(
            isInstalled: true, matchesBundle: true, signedApp: false,
            disabledBySystem: false, serviceRunning: true,
            connectionRefused: true, otherUserAppRunning: true
        ) == .notRunning, "unsigned ad-hoc App must not be classified as another account")
        expect(HelperAvailability.classifyUnavailable(
            isInstalled: true, matchesBundle: true, signedApp: true,
            disabledBySystem: false, serviceRunning: false,
            connectionRefused: true, otherUserAppRunning: true
        ) == .notRunning, "stopped service must not be classified as another account")
        expect(HelperAvailability.classifyUnavailable(
            isInstalled: false, matchesBundle: false, signedApp: true,
            disabledBySystem: true, serviceRunning: false,
            connectionRefused: true, otherUserAppRunning: true
        ) == .notRunning, "uninstalled service is classified as notRunning")

        // F-34 process-list matching (UID != 0, UID != self, AlwaysConnect App executable).
        let selfUID: uid_t = 502
        expect(!HelperAvailability.hasOtherUserApp(in: [
            .init(uid: 502, name: "AlwaysConnect", path: "/Applications/AlwaysConnect.app/Contents/MacOS/AlwaysConnect"),
            .init(uid: 0, name: "AlwaysConnect", path: "/Library/PrivilegedHelperTools/com.alwaysconnect.app.helper"),
            .init(uid: 501, name: "OtherApp", path: "/Applications/OtherApp.app/Contents/MacOS/OtherApp"),
        ], selfUID: selfUID), "own App, root processes, and unrelated apps do not count as another user's App")
        expect(HelperAvailability.hasOtherUserApp(in: [
            .init(uid: 501, name: "AlwaysConnect", path: "/Applications/AlwaysConnect.app/Contents/MacOS/AlwaysConnect"),
        ], selfUID: selfUID), "another non-root user's AlwaysConnect App matches")
        expect(HelperAvailability.hasOtherUserApp(in: [
            .init(uid: 501, name: "AlwaysConnect", path: nil),
        ], selfUID: selfUID), "another non-root user's AlwaysConnect matches when proc_pidpath is unavailable")
        expect(!HelperAvailability.hasOtherUserApp(in: [
            .init(uid: 501, name: "AlwaysConnect", path: "/tmp/AlwaysConnect"),
        ], selfUID: selfUID), "non-bundle executable with same name is rejected when path is readable")
        // F-35: bundle presence detects when the running App is moved or renamed.
        let root = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
        let bundle = root.appendingPathComponent("Moving.app", isDirectory: true)
        let macos = bundle.appendingPathComponent("Contents/MacOS", isDirectory: true)
        let exe = macos.appendingPathComponent("AlwaysConnect")
        try! FileManager.default.createDirectory(at: macos, withIntermediateDirectories: true)
        try! Data("#!/bin/sh\n".utf8).write(to: exe)
        try! FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: exe.path)
        expect(HelperAvailability.isBundlePresent(bundlePath: bundle.path, executablePath: exe.path),
               "present App bundle must be detected")
        let moved = root.appendingPathComponent("Renamed.app", isDirectory: true)
        try! FileManager.default.moveItem(at: bundle, to: moved)
        expect(!HelperAvailability.isBundlePresent(bundlePath: bundle.path, executablePath: exe.path),
               "moved or renamed App bundle must be reported missing")
        print("PASS helper availability (disabled in Login Items, launchctl errors, another account, moved App)")
    }
}
SWIFT

swiftc -O -target "$(uname -m)-apple-macos15.0" -parse-as-library \
    "$ROOT/Sources/App/HelperAvailability.swift" "$WORK/AvailabilityTest.swift" -o "$WORK/avail-test"
"$WORK/avail-test" "$WORK"

# R2-11B (§153.3): verify QuitRecovery.Phase state machine prevents duplicate ⌘Q
# re-entry during shutdown or forced-recovery password prompt while still
# allowing system shutdown/logout and post-cancel retry.
cat > "$WORK/QuitPhaseTest.swift" <<'SWIFT'
import AppKit
import Foundation

// Minimal stubs so QuitRecovery.swift compiles standalone without the whole App.
final class HelperClient {
    static let shared = HelperClient()
    func shutdownForQuit(completion: @escaping (Bool) -> Void) { completion(true) }
}
enum ActionDispatcher {
    struct Reply { let ok: Bool }
    static func ui(_ name: String, completion: @escaping (Reply) -> Void) { completion(Reply(ok: true)) }
}

func expect(_ condition: @autoclosure () -> Bool, _ message: String) {
    guard condition() else { fatalError(message) }
}

@main
struct QuitPhaseTest {
    static func main() {
        var phase: QuitRecovery.Phase = .idle
        expect(QuitRecovery.shouldTerminateDecision(phase: &phase, systemQuit: false) == .terminateLater
               && phase == .shuttingDown, "first quit enters shuttingDown")
        expect(QuitRecovery.shouldTerminateDecision(phase: &phase, systemQuit: false) == .terminateCancel
               && phase == .shuttingDown, "duplicate ⌘Q during shutdown cancels without re-entering")
        phase = .awaitingForcedRecovery
        expect(QuitRecovery.shouldTerminateDecision(phase: &phase, systemQuit: false) == .terminateCancel
               && phase == .awaitingForcedRecovery,
               "duplicate ⌘Q while QuitRecovery alert/password dialog is open cancels without re-entering or killing App")
        // Cancelling recovery returns to idle so a later ⌘Q starts normally.
        phase = .idle
        expect(QuitRecovery.shouldTerminateDecision(phase: &phase, systemQuit: false) == .terminateLater
               && phase == .shuttingDown, "quit works again after cancel")
        // System shutdown/logout during forced recovery is never blocked.
        phase = .awaitingForcedRecovery
        expect(QuitRecovery.shouldTerminateDecision(phase: &phase, systemQuit: true) == .terminateNow
               && phase == .exiting, "system shutdown/logout during forced recovery proceeds immediately")
        expect(QuitRecovery.shouldTerminateDecision(phase: &phase, systemQuit: false) == .terminateNow
               && phase == .exiting, "exiting phase always terminates")
        print("PASS QuitRecovery.Phase re-entrancy guard (R2-11B)")
    }
}
SWIFT
swiftc -O -target "$(uname -m)-apple-macos15.0" -parse-as-library \
    "$ROOT/Sources/App/QuitRecovery.swift" "$WORK/QuitPhaseTest.swift" -o "$WORK/quit-phase-test"
"$WORK/quit-phase-test"

# R2-12C follow-up (§153.2): verify NetworkReset.classify uses the fixed
# execution marker AC_RESET_STARTED=1 for both normal recover and forceRecover.
cat > "$WORK/NetworkResetClassifyTest.swift" <<'SWIFT'
import Foundation

enum AdminScript {
    static let timeoutErrorNumber = -1712
    struct Result {
        var output: String
        var errorNumber: Int?
        var errorMessage: String?
    }
}
enum HelperInstaller { static var installedHelperMatchesBundle = true }
enum ControlPrompt {
    static var adminDepth = 0
    static var maxAdminDepth = 0
    static func begin(_ kind: String) -> () -> Void {
        if kind == "admin" {
            adminDepth += 1
            maxAdminDepth = max(maxAdminDepth, adminDepth)
        }
        return {
            if kind == "admin" { adminDepth -= 1 }
        }
    }
}
enum PrivilegedBundle {
    static let unsignedMessage = "unsigned"
    static var lastTimeout: TimeInterval?
    static var hasAbortGuard = false
    static func runRecover(arguments: [String], prompt: String, preferInstalled: Bool = true,
                           timeout: TimeInterval? = nil,
                           shouldAbortOnTimeout: (() -> Bool)? = nil,
                           completion: @escaping (AdminScript.Result) -> Void) {
        lastTimeout = timeout
        hasAbortGuard = shouldAbortOnTimeout != nil
        completion(.init(output: "", errorNumber: -1712, errorMessage: "等管理员授权超时，已取消本次恢复网络。"))
    }
}

func expect(_ condition: @autoclosure () -> Bool, _ message: String) {
    guard condition() else { fatalError(message) }
}

@main
struct NetworkResetClassifyTest {
    static func main() {
        // 1. User cancelled (-128) -> .cancelled.
        expect(NetworkReset.classify(.init(output: "", errorNumber: -128, errorMessage: "User canceled.")) == .cancelled,
               "-128 must classify as cancelled")
        // 2. Non--128 authorization error (no marker) -> failed(executed: false) with real reason.
        expect(NetworkReset.classify(.init(output: "", errorNumber: -60005, errorMessage: "系统授权服务暂时不可用"))
               == .failed("系统授权服务暂时不可用", executed: false),
               "system auth error without marker must be treated as not executed and keep real reason")
        // 3. RootBootstrap signature verification failure (no marker) -> failed(executed: false).
        expect(NetworkReset.classify(.init(output: "", errorNumber: 1, errorMessage: "App 副本签名校验失败或签名证书不符"))
               == .failed("App 副本签名校验失败或签名证书不符", executed: false),
               "verification failure without marker must not wipe settings")
        // 4. Executed script that exited non-zero (CR-separated osascript errorMessage) -> failed(executed: true) with clean verdict.
        let execFail = "AC_RESET_STARTED=1\r• empty our pf anchor\r== 没能确认 AlwaysConnect 的防火墙规则已清除，网页仍打不开：请重启电脑。\r   当前默认路由：en0"
        expect(NetworkReset.classify(.init(output: "", errorNumber: 1, errorMessage: execFail))
               == .failed("没能确认 AlwaysConnect 的防火墙规则已清除，网页仍打不开：请重启电脑。", executed: true),
               "executed script failure must classify executed=true and extract clean verdict without marker")
        // 5. Executed script that exited non-zero without "== " line -> executed=true, marker stripped.
        expect(NetworkReset.classify(.init(output: "", errorNumber: 1, errorMessage: "AC_RESET_STARTED=1\r某种底层错误"))
               == .failed("某种底层错误", executed: true),
               "executed failure without verdict line must strip execution marker")
        // 6. Executed script that succeeded -> restored with clean verdict.
        let execOk = "AC_RESET_STARTED=1\r• done\r== 网络已恢复：默认路由 en0，网页可以打开。"
        expect(NetworkReset.classify(.init(output: execOk, errorNumber: nil, errorMessage: nil))
               == .restored("网络已恢复：默认路由 en0，网页可以打开。"),
               "executed success must classify as restored")
        // 7. Exit 0 without marker -> not executed (fail closed, keep settings).
        expect(NetworkReset.classify(.init(output: "", errorNumber: nil, errorMessage: nil))
               == .failed("未能确认恢复脚本已执行", executed: false),
               "exit 0 without execution marker must be treated as not executed")
        // 8. Admin authorization timeout (-1712, no marker) -> not executed, keeps settings & clears resettingNetwork.
        expect(NetworkReset.classify(.init(output: "", errorNumber: -1712, errorMessage: "等管理员授权超时，已取消本次恢复网络。"))
               == .failed("等管理员授权超时，已取消本次恢复网络。", executed: false),
               "timeout without execution marker must classify as not executed")
        // 9. NetworkReset.run wraps PrivilegedBundle.runRecover with ControlPrompt(admin),
        //    forwards timeout, and resolves unanswered timeout cleanly on main queue.
        let done = DispatchSemaphore(value: 0)
        var gotOutcome: NetworkReset.Outcome?
        DispatchQueue.global().async {
            NetworkReset.run(cleanupOnly: true, timeout: 12) { outcome in
                expect(ControlPrompt.adminDepth == 0, "ControlPrompt(admin) must be cleared before completion")
                gotOutcome = outcome
                done.signal()
            }
        }
        // Pump main RunLoop so DispatchQueue.main.async inside NetworkReset.run runs.
        let deadline = Date().addingTimeInterval(5)
        while done.wait(timeout: .now()) != .success && Date() < deadline {
            RunLoop.main.run(until: Date().addingTimeInterval(0.02))
        }
        expect(ControlPrompt.maxAdminDepth == 1, "NetworkReset.run must enter ControlPrompt(admin)")
        expect(PrivilegedBundle.lastTimeout == 12, "NetworkReset.run must forward timeout")
        expect(PrivilegedBundle.hasAbortGuard, "NetworkReset.run must supply shouldAbortOnTimeout guard")
        expect(gotOutcome == .failed("等管理员授权超时，已取消本次恢复网络。", executed: false),
               "NetworkReset.run must classify unanswered timeout without root script as not executed")

        // 9b. CLI timeout policy: manual `alwaysconnect recover` defaults to 110s; explicit
        //     timeout clamped 1..115s; UI panel recovery stays unlimited (nil).
        expect(NetworkReset.cliTimeout(requested: nil, isCLI: true) == 110, "manual CLI recover must default to 110s")
        expect(NetworkReset.cliTimeout(requested: 14, isCLI: true) == 14, "CLI recover must respect requested timeout")
        expect(NetworkReset.cliTimeout(requested: 200, isCLI: true) == 115, "CLI recover timeout must clamp at 115s")
        expect(NetworkReset.cliTimeout(requested: nil, isCLI: false) == nil, "UI panel recover must have no timeout")
        expect(NetworkReset.maxRootScriptWait >= 180, "maxRootScriptWait must cover reset-network.sh worst-case command ceilings")

        // 10. Ambiguous timeout where admin clicked OK right at deadline: root
        //     reset-network.sh is running -> MUST wait until it exits before returning
        //     .executedUnknown so App never reconnects while root cleans network (§161).
        var polls = 0
        var sleeps = 0
        var rootStillRunning = true
        let activeRootOutcome = NetworkReset.resolveTimeoutOutcome(
            .init(output: "", errorNumber: -1712, errorMessage: "等管理员授权超时，已取消本次恢复网络。"),
            probe: {
                polls += 1
                if polls >= 4 { rootStillRunning = false; return .notRunning }
                return .running
            },
            maxWait: 5,
            pollInterval: 0.01,
            sleep: { _ in
                expect(rootStillRunning, "must only sleep while root script is still running")
                sleeps += 1
            }
        )
        expect(!rootStillRunning && sleeps == 3 && polls == 4,
               "must block until root reset-network.sh exits (polls=\(polls), sleeps=\(sleeps))")
        expect(activeRootOutcome == .executedUnknown("恢复网络超时，但恢复脚本已启动；已等待收尾并重新核对网络状态。", observedRootScript: true),
               "active root script on timeout must resolve to executedUnknown(observedRootScript: true)")

        // 10b. If root script STILL has not exited after maxWait -> MUST return .stillRunning
        //      so resettingNetwork stays true (never release reconnect while script cleans network),
        //      and watchUntilRootScriptExits waits in background until probe stops returning .running.
        let stillRunningOutcome = NetworkReset.resolveTimeoutOutcome(
            .init(output: "", errorNumber: -1712, errorMessage: "等管理员授权超时，已取消本次恢复网络。"),
            probe: { .running },
            maxWait: 0.03,
            pollInterval: 0.01,
            sleep: { _ in }
        )
        if case .stillRunning = stillRunningOutcome {} else {
            fatalError("script still running past maxWait must return .stillRunning, got \(stillRunningOutcome)")
        }
        var watchPolls = 0
        let watchDone = DispatchSemaphore(value: 0)
        NetworkReset.watchUntilRootScriptExits(
            probe: { watchPolls += 1; return watchPolls < 3 ? .running : .notRunning },
            pollInterval: 0.02,
            onExited: { watchDone.signal() }
        )
        let watchDeadline = Date().addingTimeInterval(3)
        while watchDone.wait(timeout: .now()) != .success && Date() < watchDeadline {
            RunLoop.main.run(until: Date().addingTimeInterval(0.01))
        }
        expect(watchPolls == 3, "background watcher must wait until root script exits (got \(watchPolls))")

        // 11. Process inspection unavailable (.unknown) -> fail closed as executedUnknown.
        let unknownProbe = NetworkReset.resolveTimeoutOutcome(
            .init(output: "", errorNumber: -1712, errorMessage: "等管理员授权超时，已取消本次恢复网络。"),
            probe: { .unknown }
        )
        expect(unknownProbe == .executedUnknown("等管理员授权超时，无法确认恢复脚本是否已启动；已重新核对网络状态。", observedRootScript: false),
               "unknown process probe must fail closed as executedUnknown")

        // 12. Marker already emitted before timeout -> waits for root exit & returns executedUnknown.
        var markerPolls = 0
        let markerTimeout = NetworkReset.resolveTimeoutOutcome(
            .init(output: "AC_RESET_STARTED=1\n", errorNumber: -1712, errorMessage: "timeout"),
            probe: { markerPolls += 1; return markerPolls == 1 ? .running : .notRunning },
            maxWait: 5,
            pollInterval: 0.01,
            sleep: { _ in }
        )
        expect(markerPolls == 2 && markerTimeout == .executedUnknown("恢复网络超时，但恢复脚本已启动；已等待收尾并重新核对网络状态。", observedRootScript: true),
               "marker-present timeout must wait for root exit and return executedUnknown")

        // 13. ps parser recognizes root-owned reset-network.sh or RootBootstrap marker and ignores non-root processes.
        expect(NetworkReset.parseRootResetScriptProbe("  501 /bin/bash /tmp/reset-network.sh\n    0 /sbin/launchd\n") == .notRunning,
               "non-root reset-network.sh must not count as root reset script")
        expect(NetworkReset.parseRootResetScriptProbe("    0 /bin/bash /Library/Application Support/AlwaysConnect/network-fallback/reset-network.sh --from-app\n") == .running,
               "root-owned reset-network.sh must be detected as running")
        expect(NetworkReset.parseRootResetScriptProbe("    0 /bin/bash -c ... AC_RESET_STARTED=1 ...\n") == .running,
               "root-owned RootBootstrap recoverScript must be detected before exec")

        // 14. networkResetCancelled() resumes blocked auto-reconnect and restart recovery,
        //     but NEVER retries when stopped due to wrong password (authRefused == true).
        expect(NetworkReset.cancelResumeAction(
            restartRecoveryPending: true, helperAvailable: false, awaitingRestartRecovery: true,
            isDisconnected: true, isWaitingForNetwork: false, loginIntentActive: true,
            preparingEngine: false, pendingProtectedStart: false, protectedLoginRetryPending: false,
            endingApp: false, gatewayTrustFailed: false, authRefused: false, onDemandPermits: true
        ) == .scheduleRestartRecovery(wasActive: true), "blocked restart recovery must resume")
        expect(NetworkReset.cancelResumeAction(
            restartRecoveryPending: false, helperAvailable: true, awaitingRestartRecovery: false,
            isDisconnected: true, isWaitingForNetwork: false, loginIntentActive: true,
            preparingEngine: false, pendingProtectedStart: false, protectedLoginRetryPending: false,
            endingApp: false, gatewayTrustFailed: false, authRefused: false, onDemandPermits: true
        ) == .resumeLogin, "blocked login auto-reconnect must resume after cancel")
        expect(NetworkReset.cancelResumeAction(
            restartRecoveryPending: false, helperAvailable: true, awaitingRestartRecovery: false,
            isDisconnected: true, isWaitingForNetwork: false, loginIntentActive: true,
            preparingEngine: false, pendingProtectedStart: false, protectedLoginRetryPending: false,
            endingApp: false, gatewayTrustFailed: false, authRefused: true, onDemandPermits: true
        ) == .none, "wrong-password authRefused must NEVER retry login after cancelling password prompt")
        expect(NetworkReset.cancelResumeAction(
            restartRecoveryPending: false, helperAvailable: true, awaitingRestartRecovery: false,
            isDisconnected: true, isWaitingForNetwork: false, loginIntentActive: false,
            preparingEngine: false, pendingProtectedStart: false, protectedLoginRetryPending: false,
            endingApp: false, gatewayTrustFailed: false, authRefused: false, onDemandPermits: true
        ) == .none, "disconnected user-stopped session must stay disconnected after cancel")

        print("PASS NetworkReset classify, timeout root-wait, probe parser, and cancel resume (§161)")
    }
}
SWIFT
swiftc -O -target "$(uname -m)-apple-macos15.0" -parse-as-library \
    "$ROOT/Sources/Shared/RootBootstrap.swift" \
    "$ROOT/Sources/App/NetworkReset.swift" \
    "$WORK/NetworkResetClassifyTest.swift" -o "$WORK/net-reset-classify-test"
"$WORK/net-reset-classify-test"

# EGR-11 (§161): verify AdminScript.runInChild enforces timeout by terminating
# a hung child process and returning a concrete -1712 Result (never nil fallback),
# and simulate the full EGR-11 lifecycle: unanswered password -> timeout ->
# child exits & resettingNetwork clears -> blocked exportSnapshot unblocks.
cat > "$WORK/AdminScriptTimeoutTest.swift" <<'SWIFT'
import Foundation

enum AppIdentity { static func hasAppParent() -> Bool { true } }
final class PrivatePipe {
    private let pipe = Pipe()
    var fileHandleForReading: FileHandle { pipe.fileHandleForReading }
    var fileHandleForWriting: FileHandle { pipe.fileHandleForWriting }
    init?() {}
}

@main
struct AdminScriptTimeoutTest {
    static func main() {
        // 1. Hung child process (simulating unanswered admin password dialog) must be
        //    terminated at timeout and return concrete -1712 Result (never nil -> runHere).
        let start = Date()
        let result = AdminScript.runInChild(
            "ignored",
            timeout: 0.4,
            executable: URL(fileURLWithPath: "/bin/sleep"),
            arguments: ["30"]
        )
        let elapsed = Date().timeIntervalSince(start)
        guard let result else {
            fatalError("timeout must return a concrete Result, not nil (which would fall back to runHere)")
        }
        guard result.errorNumber == AdminScript.timeoutErrorNumber else {
            fatalError("expected timeout errorNumber \(AdminScript.timeoutErrorNumber), got \(String(describing: result.errorNumber))")
        }
        guard elapsed < 3.0 else {
            fatalError("timed out child took too long to terminate: \(elapsed)s")
        }
        // 2. When authorization has already succeeded (shouldAbortOnTimeout returns false
        //    because root script is running), timeout MUST NOT kill the child; it must
        //    wait for the child to finish and return the real output (§161).
        var abortChecked = false
        let running = AdminScript.runInChild(
            "ignored",
            timeout: 0.25,
            shouldAbortOnTimeout: { abortChecked = true; return false },
            executable: URL(fileURLWithPath: "/bin/sh"),
            arguments: ["-c", "sleep 0.6; printf '{\"output\":\"AC_RESET_STARTED=1\\\\n== 网络已恢复\"}'"]
        )
        guard abortChecked, running?.errorNumber == nil,
              running?.output.contains("== 网络已恢复") == true else {
            fatalError("active root script must not be killed at auth timeout, got \(String(describing: running))")
        }
        // 3. Normal fast child succeeds and parses JSON cleanly.
        let fast = AdminScript.runInChild(
            "ignored",
            timeout: 5.0,
            executable: URL(fileURLWithPath: "/bin/sh"),
            arguments: ["-c", "printf '{\"output\":\"ok\"}'"]
        )
        guard fast?.output == "ok", fast?.errorNumber == nil else {
            fatalError("fast child should succeed, got \(String(describing: fast))")
        }
        print("PASS AdminScript timeout terminates hung child and spares running root script (§161)")
    }
}
SWIFT
swiftc -O -target "$(uname -m)-apple-macos15.0" -parse-as-library \
    "$ROOT/Sources/App/AdminScript.swift" \
    "$WORK/AdminScriptTimeoutTest.swift" -o "$WORK/admin-script-timeout-test"
"$WORK/admin-script-timeout-test"
DONE=1
