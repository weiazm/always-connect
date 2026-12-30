import AppKit

/// Coordinates graceful quit with forced-recovery fallback when the background
/// service does not respond while the network is still held (DESIGN §140.1).
enum QuitRecovery {
    /// Re-entrancy guard for `applicationShouldTerminate:` (DESIGN §153.3, R2-11B).
    /// Keeps `.awaitingForcedRecovery` active while the modal alert and admin
    /// password prompt are open so a second ⌘Q neither re-enters quit nor
    /// immediately terminates the App mid-recovery.
    enum Phase: Equatable {
        case idle
        case shuttingDown
        case awaitingForcedRecovery
        case exiting
    }

    static func shouldTerminateDecision(phase: inout Phase, systemQuit: Bool) -> NSApplication.TerminateReply {
        if systemQuit {
            phase = .exiting
            return .terminateNow
        }
        switch phase {
        case .idle:
            phase = .shuttingDown
            return .terminateLater
        case .shuttingDown, .awaitingForcedRecovery:
            return .terminateCancel
        case .exiting:
            return .terminateNow
        }
    }

    /// Four-char codes for `kAEQuitReason` ('why?') delivered by loginwindow on
    /// macOS shutdown, restart, and user logout (before `willPowerOffNotification`).
    private static let quitReasonKeyword: AEKeyword = 0x7768_793f // 'why?'
    private static let systemQuitReasons: Set<OSType> = [
        0x7368_7574, // 'shut' (kAEShutDown)
        0x7265_7374, // 'rest' (kAERestart)
        0x6c6f_676f, // 'logo' (kAELogOut)
        0x726c_676f, // 'rlgo' (kAEReallyLogOut)
    ]

    private static var nonInteractiveRequested = false

    static func markNonInteractiveQuit() {
        nonInteractiveRequested = true
    }

    static func consumeNonInteractiveQuit() -> Bool {
        defer { nonInteractiveRequested = false }
        return nonInteractiveRequested
    }

    static func isSystemQuitReason(_ code: OSType) -> Bool {
        systemQuitReasons.contains(code)
    }

    /// Synchronously inspects the active Apple Event inside
    /// `applicationShouldTerminate:` so macOS shutdown, restart and logout
    /// never block on a modal recovery dialog.
    static func isSystemLogoutOrShutdown() -> Bool {
        guard let event = NSAppleEventManager.shared().currentAppleEvent,
              let reason = event.attributeDescriptor(forKeyword: quitReasonKeyword) else { return false }
        return isSystemQuitReason(reason.typeCodeValue)
    }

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
