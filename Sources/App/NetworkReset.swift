import Foundation

/// The panel's "恢复网络" (DESIGN.md §24.6): the bundled
/// reset-network.sh, run as root behind the standard macOS administrator
/// password dialog, after the App has ended its own VPN session. It works
/// offline and does not need the background service to answer: it is the
/// way back when something we changed has left the Mac without network.
enum NetworkReset {
    enum Outcome {
        case restored(String)
        case failed(String, executed: Bool = true)
        case cancelled
    }

    static func run(cleanupOnly: Bool = false, completion: @escaping (Outcome) -> Void) {
        let arguments = cleanupOnly ? ["--from-app", "--cleanup-only"] : ["--from-app"]
        PrivilegedBundle.runRecover(arguments: arguments,
                                    prompt: "AlwaysConnect 要把网络恢复到直连：断开 Cisco，清除它改过的路由、DNS 和防火墙设置。",
                                    preferInstalled: HelperInstaller.installedHelperMatchesBundle) { result in
            if let code = result.errorNumber {
                if code == -128 {
                    completion(.cancelled)
                } else {
                    let executed = result.errorMessage != PrivilegedBundle.unsignedMessage
                    completion(.failed(lastLine(result.errorMessage ?? "") ?? "恢复没有完成", executed: executed))
                }
            } else {
                completion(.restored(lastLine(result.output) ?? "网络已恢复"))
            }
        }
    }

    /// The script's verdict is its last "== ..." line.
    private static func lastLine(_ text: String) -> String? {
        text.split(whereSeparator: \.isNewline)
            .last { $0.hasPrefix("== ") }
            .map { String($0.dropFirst(3)) }
    }
}
