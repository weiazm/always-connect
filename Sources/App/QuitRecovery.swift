import AppKit

/// Coordinates graceful quit with forced-recovery fallback when the background
/// service does not respond while the network is still held (DESIGN §140.1).
enum QuitRecovery {
    static func shutdown(completion: @escaping (Bool) -> Void) {
        HelperClient.shared.shutdownForQuit(completion: completion)
    }

    static func offerForcedRecovery(thenExit exitNow: @escaping () -> Void,
                                    onRestoreSucceeded: @escaping () -> Void,
                                    onCancel: @escaping () -> Void) {
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = "后台服务没有回应，网络仍被拦截"
        alert.informativeText = "如果直接退出，这台电脑会继续上不了网。请先强制恢复网络再退出。"
        alert.addButton(withTitle: "强制恢复网络并退出")
        alert.addButton(withTitle: "取消退出")
        alert.addButton(withTitle: "仍然退出")
        switch alert.runModal() {
        case .alertFirstButtonReturn:
            ActionDispatcher.ui("recover.force") { result in
                if result.ok {
                    onRestoreSucceeded()
                    exitNow()
                } else {
                    onCancel()
                }
            }
        case .alertThirdButtonReturn:
            onRestoreSucceeded()
            exitNow()
        default:
            onCancel()
        }
    }
}
