import Foundation

/// The panel's "恢复网络" (DESIGN.md §24.6): the bundled
/// reset-network.sh, run as root behind the standard macOS administrator
/// password dialog, after the App has ended its own VPN session. It works
/// offline and does not need the background service to answer: it is the
/// way back when something we changed has left the Mac without network.
enum NetworkReset {
    enum Outcome: Equatable {
        case restored(String)
        case failed(String, executed: Bool = true)
        /// Timeout hit after `--admin-script` exited, and either the execution
        /// marker appeared, a root `reset-network.sh` process finished, or
        /// process inspection was unavailable. Caller must re-read real
        /// service/PF state before clearing `resettingNetwork` (§161).
        case executedUnknown(String, observedRootScript: Bool)
        /// Root recovery script is STILL running past `maxRootScriptWait`.
        /// Caller MUST keep `resettingNetwork == true` and wait in background
        /// via `watchUntilRootScriptExits` before re-reading state and releasing
        /// reconnect (§161).
        case stillRunning(String)
        case cancelled
    }

    enum RootScriptProbe: Equatable {
        case notRunning
        case running
        case unknown
    }

    /// Decision for resuming work that was held off while `resettingNetwork` was true (§161).
    enum CancelResumeAction: Equatable {
        case none
        case scheduleRestartRecovery(wasActive: Bool)
        case resumeLogin
    }

    static let executionMarker = RootBootstrap.recoverExecutionMarker
    /// Default authorization timeout for interactive CLI `alwaysconnect recover`
    /// when no explicit `timeout` is given (strictly under ControlServer's 120 s cap).
    static let cliDefaultTimeout: TimeInterval = 110
    /// Worst-case total runtime budget of `reset-network.sh` across all 6 stages
    /// when every bounded command hits its `CMD_TIMEOUT=4` (5 s wall) ceiling
    /// (~17s stop + ~35s PF + ~45s routes + ~30s DNS + ~51s safety/reload + ~13s verify).
    static let maxRootScriptWait: TimeInterval = 180

    static func cliTimeout(requested: Int?, isCLI: Bool) -> TimeInterval? {
        guard isCLI else { return nil }
        if let requested {
            return TimeInterval(min(max(requested, 1), 115))
        }
        return cliDefaultTimeout
    }

    static func run(cleanupOnly: Bool = false, timeout: TimeInterval? = nil,
                    completion: @escaping (Outcome) -> Void) {
        let arguments = cleanupOnly ? ["--from-app", "--cleanup-only"] : ["--from-app"]
        let doneWaiting = ControlPrompt.begin("admin")
        PrivilegedBundle.runRecover(
            arguments: arguments,
            prompt: "AlwaysConnect 要把网络恢复到直连：断开 Cisco，清除它改过的路由、DNS 和防火墙设置。",
            preferInstalled: HelperInstaller.installedHelperMatchesBundle,
            timeout: timeout,
            shouldAbortOnTimeout: { probeRootResetScript() == .notRunning }
        ) { result in
            if result.errorNumber == AdminScript.timeoutErrorNumber {
                DispatchQueue.global(qos: .userInitiated).async {
                    let outcome = resolveTimeoutOutcome(result)
                    DispatchQueue.main.async {
                        doneWaiting()
                        completion(outcome)
                    }
                }
            } else {
                doneWaiting()
                completion(classify(result))
            }
        }
    }

    /// Inspects the system process table read-only for an active root-owned
    /// `reset-network.sh` or `RootBootstrap` recovery shell. Fails closed with
    /// `.unknown` if `ps` fails.
    static func probeRootResetScript() -> RootScriptProbe {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/bin/ps")
        p.arguments = ["-axo", "uid=,args="]
        let out = Pipe()
        p.standardOutput = out
        p.standardError = FileHandle.nullDevice
        guard (try? p.run()) != nil else { return .unknown }
        let data = out.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        guard p.terminationStatus == 0 else { return .unknown }
        return parseRootResetScriptProbe(String(decoding: data, as: UTF8.self))
    }

    static func parseRootResetScriptProbe(_ psOutput: String) -> RootScriptProbe {
        for raw in psOutput.split(whereSeparator: \.isNewline) {
            let trimmed = raw.trimmingCharacters(in: .whitespaces)
            guard !trimmed.isEmpty else { continue }
            let parts = trimmed.split(maxSplits: 1, whereSeparator: \.isWhitespace)
            guard parts.count == 2, parts[0] == "0" else { continue }
            let cmd = parts[1]
            if cmd.contains("reset-network.sh") || cmd.contains(executionMarker) {
                return .running
            }
        }
        return .notRunning
    }

    /// Resolves an `--admin-script` timeout after the child has already exited (§161):
    /// - If the root script started (marker seen or root script running), wait up to
    ///   `maxWait` (default `maxRootScriptWait` = 180 s) until it finishes.
    /// - If it is STILL running past `maxWait`, return `.stillRunning` so the caller
    ///   keeps `resettingNetwork == true` and watches in background — never releasing
    ///   auto-reconnect while network cleanup is still active.
    /// - If process inspection is unavailable (`.unknown`), fail closed as `.executedUnknown`.
    /// - Only when there is no marker AND no root script is running do we classify as
    ///   unexecuted (`.failed(..., executed: false)`).
    static func resolveTimeoutOutcome(
        _ result: AdminScript.Result,
        probe: () -> RootScriptProbe = probeRootResetScript,
        maxWait: TimeInterval = maxRootScriptWait,
        pollInterval: TimeInterval = 0.25,
        sleep: (TimeInterval) -> Void = { Thread.sleep(forTimeInterval: $0) }
    ) -> Outcome {
        guard result.errorNumber == AdminScript.timeoutErrorNumber else {
            return classify(result)
        }
        let markerSeen = hasExecutionMarker(result.output) || hasExecutionMarker(result.errorMessage ?? "")
        let initial = probe()
        if !markerSeen && initial == .notRunning {
            return .failed(cleanMessage(result.errorMessage ?? "") ?? "等管理员授权超时，已取消本次恢复网络。", executed: false)
        }
        let observedRoot = markerSeen || initial == .running
        var finalState = initial
        if initial == .running || markerSeen {
            let deadline = Date().addingTimeInterval(max(0, maxWait))
            while finalState == .running && Date() < deadline {
                sleep(pollInterval)
                finalState = probe()
            }
        }
        if finalState == .running {
            return .stillRunning("恢复脚本仍在后台执行，请等待完成；完成前不会自动重连。")
        }
        let message = observedRoot
            ? "恢复网络超时，但恢复脚本已启动；已等待收尾并重新核对网络状态。"
            : "等管理员授权超时，无法确认恢复脚本是否已启动；已重新核对网络状态。"
        return .executedUnknown(message, observedRootScript: observedRoot)
    }

    /// Background watcher when a root recovery script outlasts `maxRootScriptWait`:
    /// keeps polling with timer leeway until the script exits, then notifies on main (§161).
    static func watchUntilRootScriptExits(
        probe: @escaping () -> RootScriptProbe = probeRootResetScript,
        pollInterval: TimeInterval = 1.0,
        onExited: @escaping () -> Void
    ) {
        let queue = DispatchQueue.global(qos: .utility)
        var active: DispatchSourceTimer? = DispatchSource.makeTimerSource(queue: queue)
        guard let timer = active else { return }
        let intervalMs = max(10, Int((pollInterval * 1000).rounded()))
        timer.schedule(deadline: .now() + .milliseconds(intervalMs),
                       repeating: .milliseconds(intervalMs),
                       leeway: .milliseconds(250))
        timer.setEventHandler {
            if probe() != .running {
                active?.cancel()
                active = nil
                DispatchQueue.main.async { onExited() }
            }
        }
        timer.resume()
    }

    /// Pure decision for resuming blocked auto-reconnect after `networkResetCancelled()` (§161).
    static func cancelResumeAction(
        restartRecoveryPending: Bool,
        helperAvailable: Bool,
        awaitingRestartRecovery: Bool,
        isDisconnected: Bool,
        isWaitingForNetwork: Bool,
        loginIntentActive: Bool,
        preparingEngine: Bool,
        pendingProtectedStart: Bool,
        protectedLoginRetryPending: Bool,
        endingApp: Bool,
        gatewayTrustFailed: Bool,
        authRefused: Bool,
        onDemandPermits: Bool
    ) -> CancelResumeAction {
        guard !endingApp, !authRefused else { return .none }
        let wasActive = awaitingRestartRecovery || !isDisconnected || loginIntentActive
        if restartRecoveryPending || (!helperAvailable && wasActive) {
            return .scheduleRestartRecovery(wasActive: wasActive)
        }
        if loginIntentActive && (isDisconnected || isWaitingForNetwork)
            && !preparingEngine && !pendingProtectedStart && !protectedLoginRetryPending
            && !gatewayTrustFailed && onDemandPermits {
            return .resumeLogin
        }
        return .none
    }

    /// Distinguishes "recovery script actually started running" from pre-run
    /// authorization/verification failures using the fixed start marker emitted
    /// by `RootBootstrap.recoverScript` (DESIGN §153.2).
    static func classify(_ result: AdminScript.Result) -> Outcome {
        if let code = result.errorNumber {
            if code == -128 {
                return .cancelled
            }
            let raw = result.errorMessage ?? ""
            if hasExecutionMarker(raw) {
                return .failed(lastLine(raw) ?? cleanMessage(raw) ?? "恢复没有完成", executed: true)
            }
            return .failed(cleanMessage(raw) ?? "未能启动恢复脚本", executed: false)
        }
        if !hasExecutionMarker(result.output) {
            return .failed(cleanMessage(result.output) ?? "未能确认恢复脚本已执行", executed: false)
        }
        return .restored(lastLine(result.output) ?? "网络已恢复")
    }

    static func hasExecutionMarker(_ text: String) -> Bool {
        text.split(whereSeparator: \.isNewline).contains { $0 == executionMarker }
    }

    /// Strips the internal execution marker so user-facing errors keep only the real reason.
    static func cleanMessage(_ text: String) -> String? {
        let lines = text.split(whereSeparator: \.isNewline)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty && $0 != executionMarker }
        guard !lines.isEmpty else { return nil }
        return lines.joined(separator: "\n")
    }

    /// The script's verdict is its last "== ..." line.
    private static func lastLine(_ text: String) -> String? {
        text.split(whereSeparator: \.isNewline)
            .last { $0.hasPrefix("== ") }
            .map { String($0.dropFirst(3)) }
    }
}
