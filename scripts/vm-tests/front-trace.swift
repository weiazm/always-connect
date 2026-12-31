import AppKit
import CoreGraphics
import Darwin

// Guest only. For SECONDS: which app is in front, where the App's panel and
// Settings are, and every left press with its time, one JSON line per change.
// Tells "the click never reached the row" from "the window did not come forward".
@main
struct FrontTrace {
    static var last: [String: String] = [:]
    static let start = ProcessInfo.processInfo.systemUptime

    static func note(_ kind: String, _ value: String, always: Bool = false) {
        guard always || last[kind] != value else { return }
        last[kind] = value
        let at = Int((ProcessInfo.processInfo.systemUptime - start) * 1000)
        print("{\"ms\":\(at),\"kind\":\"\(kind)\",\"value\":\"\(value)\"}")
        fflush(stdout)
    }

    static func look() {
        let ours = Set(NSRunningApplication.runningApplications(withBundleIdentifier: "com.alwaysconnect.app").map(\.processIdentifier))
        let rows = CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements], kCGNullWindowID) as? [[String: Any]] ?? []
        var height = 0
        var panel: pid_t?, settings: pid_t?, topNormal: pid_t?
        for row in rows {
            guard let pid = row[kCGWindowOwnerPID as String] as? pid_t,
                  let raw = row[kCGWindowBounds as String] as? [String: Any],
                  let box = CGRect(dictionaryRepresentation: raw as CFDictionary) else { continue }
            if (row[kCGWindowLayer as String] as? Int) == 0, topNormal == nil { topNormal = pid }
            guard ours.contains(pid) else { continue }
            if box.width == 340, box.height >= 200, panel == nil { panel = pid; height = Int(box.height) }
            if box.width >= 850, box.height >= 400, settings == nil { settings = pid }
        }
        let front = NSWorkspace.shared.frontmostApplication
        let role = { (pid: pid_t?) -> String in
            guard let pid else { return "none" }
            if pid == settings { return "settings" }
            return ours.contains(pid) ? "menu" : "other"
        }
        note("front", role(front?.processIdentifier))
        note("panel", panel == nil ? "closed" : "open")
        if panel != nil { note("height", String(height)) }
        note("top", role(topNormal))
    }

    static func main() {
        var virtual: Int32 = 0
        var size = MemoryLayout<Int32>.size
        guard sysctlbyname("kern.hv_vmm_present", &virtual, &size, nil, 0) == 0, virtual == 1,
              CommandLine.arguments.count == 2, let seconds = Double(CommandLine.arguments[1]), seconds <= 30 else { exit(2) }
        let app = NSApplication.shared
        app.setActivationPolicy(.prohibited)
        let monitor = NSEvent.addGlobalMonitorForEvents(matching: [.leftMouseDown, .leftMouseUp]) { event in
            let system = ProcessInfo.processInfo.systemUptime
                - CGEventSource.secondsSinceLastEventType(.combinedSessionState, eventType: .leftMouseDown)
            note(event.type == .leftMouseDown ? "down" : "up",
                 "stamp \(Int((event.timestamp - start) * 1000)) system \(Int((system - start) * 1000))", always: true)
        }
        while ProcessInfo.processInfo.systemUptime - start < seconds {
            look()
            if let event = app.nextEvent(matching: .any, until: Date().addingTimeInterval(0.01), inMode: .default, dequeue: true) {
                app.sendEvent(event)
            }
        }
        withExtendedLifetime(monitor) {}
    }
}
