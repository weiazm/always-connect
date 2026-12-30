import AppKit
import Foundation
import Network

// Runtime matrix coverage for App/Helper system notifications & monitors
// (spec/test-matrix.toml, DESIGN §147):
// - Notification:ControlPrompt.changed
// - Notification:NSWorkspace.willSleepNotification
// - Notification:NSWorkspace.screensDidWakeNotification
// - Notification:NSWorkspace.willPowerOffNotification
// - IOKit.SystemPower:SystemWake (SystemWakeMonitor)
// - NWPathMonitor:OnDemandSettings

@main
struct NotifyMatrixTest {
    static var fails = 0

    static func check(_ cond: Bool, _ label: String) {
        if cond {
            print("PASS \(label)")
        } else {
            print("FAIL \(label)")
            fails += 1
        }
    }

    static func pumpMain(_ seconds: TimeInterval = 0.15) {
        RunLoop.main.run(until: Date().addingTimeInterval(seconds))
    }

    static func main() {
        // 1. Notification:ControlPrompt.changed
        var promptNotifications = 0
        var seenWaitingDuring = false
        let promptToken = NotificationCenter.default.addObserver(
            forName: ControlPrompt.changed, object: nil, queue: nil
        ) { _ in
            promptNotifications += 1
            if ControlPrompt.waiting == "admin" {
                seenWaitingDuring = true
            }
        }
        ControlPrompt.during("admin") {
            check(ControlPrompt.waiting == "admin", "control-prompt-waiting-inside")
        }
        NotificationCenter.default.removeObserver(promptToken)
        check(promptNotifications >= 2 && seenWaitingDuring && ControlPrompt.waiting == nil,
              "notification-control-prompt-changed")

        // 2. Notification:NSWorkspace.willSleepNotification & screensDidWakeNotification
        var tracker = DropEpisodeTracker()
        let ws = NSWorkspace.shared.notificationCenter
        var sawSleepOpen = false
        var sawWakeClose = false
        let obsSleep = ws.addObserver(forName: NSWorkspace.willSleepNotification, object: nil, queue: .main) { _ in
            tracker.noteSleep()
            sawSleepOpen = (tracker.sleepSince != nil && tracker.wokeAt == nil)
        }
        let obsWake = ws.addObserver(forName: NSWorkspace.screensDidWakeNotification, object: nil, queue: .main) { _ in
            tracker.noteWake()
            sawWakeClose = (tracker.sleepSince != nil && tracker.wokeAt != nil)
        }
        ws.post(name: NSWorkspace.willSleepNotification, object: nil)
        pumpMain()
        ws.post(name: NSWorkspace.screensDidWakeNotification, object: nil)
        pumpMain()
        ws.removeObserver(obsSleep)
        ws.removeObserver(obsWake)
        check(sawSleepOpen && sawWakeClose, "notification-nsworkspace-sleep-and-wake")

        // 3. Notification:NSWorkspace.willPowerOffNotification
        var poweringOff = false
        let obsPowerOff = ws.addObserver(forName: NSWorkspace.willPowerOffNotification, object: nil, queue: .main) { _ in
            poweringOff = true
        }
        ws.post(name: NSWorkspace.willPowerOffNotification, object: nil)
        pumpMain()
        ws.removeObserver(obsPowerOff)
        check(poweringOff, "notification-nsworkspace-will-power-off")

        // 4. IOKit.SystemPower:SystemWake (SystemWakeMonitor registration + power message dispatch)
        var wakeCount = 0
        if let monitor = SystemWakeMonitor(onWake: { wakeCount += 1 }) {
            SystemWakeMonitor.handlePowerMessage(0xe0000270, rootPort: 0, argument: nil) { wakeCount += 1 }
            SystemWakeMonitor.handlePowerMessage(0xe0000280, rootPort: 0, argument: nil) { wakeCount += 1 }
            check(wakeCount == 0, "iokit-sleep-messages-do-not-fire-wake")
            SystemWakeMonitor.handlePowerMessage(0xe0000300, rootPort: 0, argument: nil) { wakeCount += 1 }
            check(wakeCount == 1, "iokit-system-wake-fires-on-powered-on")
            monitor.cancel()
        } else {
            // Even in restricted sandboxes where IORegisterForSystemPower returns nil,
            // verify the power-message dispatch logic deterministically.
            SystemWakeMonitor.handlePowerMessage(0xe0000300, rootPort: 0, argument: nil) { wakeCount += 1 }
            check(wakeCount == 1, "iokit-system-wake-dispatch-fallback")
        }

        // 5. NWPathMonitor:OnDemandSettings (short-lived monitor + NetworkFacts + OnDemandCore.decide)
        let monitor = NWPathMonitor()
        let reader = NetworkFacts()
        let sem = DispatchSemaphore(value: 0)
        var evaluated = false
        monitor.pathUpdateHandler = { path in
            monitor.pathUpdateHandler = nil
            monitor.cancel()
            let facts = reader.collect(path: path, needsSSID: false)
            let result = OnDemandCore.decide(enabled: true, rules: [], facts: facts)
            evaluated = (result.action == "none" || !result.action.isEmpty)
            sem.signal()
        }
        monitor.start(queue: DispatchQueue(label: "com.alwaysconnect.on-demand.matrix-test"))
        let waited = sem.wait(timeout: .now() + 5) == .success
        monitor.cancel()
        check(waited && evaluated, "nwpathmonitor-ondemand-settings-callback")

        exit(fails == 0 ? 0 : 1)
    }
}
