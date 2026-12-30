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
        case cancelled
    }

    static let executionMarker = RootBootstrap.recoverExecutionMarker

    static func run(cleanupOnly: Bool = false, completion: @escaping (Outcome) -> Void) {
        let arguments = cleanupOnly ? ["--from-app", "--cleanup-only"] : ["--from-app"]
        PrivilegedBundle.runRecover(arguments: arguments,
                                    prompt: "AlwaysConnect 要把网络恢复到直连：断开 Cisco，清除它改过的路由、DNS 和防火墙设置。",
                                    preferInstalled: HelperInstaller.installedHelperMatchesBundle) { result in
            completion(classify(result))
        }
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
