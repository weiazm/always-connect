import Darwin
import Foundation

/// Why the background service could not be reached when installed or running.
enum HelperUnavailableReason: String, Equatable {
    case disabledInLoginItems
    case usedByAnotherAccount
    case notRunning
}

/// Pure parsers and classification for background-service availability
/// (DESIGN §140.1, §140.4, §140.5). Kept free of AppKit/XPC so unit harnesses
/// compile and exercise it directly.
enum HelperAvailability {
    static let serviceLabel = "com.alwaysconnect.app.helper"
    static let disabledMarker = "SERVICE_DISABLED_IN_LOGIN_ITEMS"

    struct ProcessEntry: Equatable {
        let uid: uid_t
        let name: String
        let path: String?
    }

    /// Parses `launchctl print-disabled system` output for our daemon label.
    /// Matches both modern (`=> disabled`) and older (`=> true`) formats.
    static func isDisabledInLaunchctlOutput(_ output: String, label: String = serviceLabel) -> Bool {
        let quoted = "\"\(label)\""
        for line in output.split(whereSeparator: \.isNewline) {
            guard line.contains(quoted), let arrow = line.range(of: "=>") else { continue }
            let value = line[arrow.upperBound...].trimmingCharacters(in: .whitespacesAndNewlines)
            if value == "disabled" || value == "true" { return true }
            if value == "enabled" || value == "false" { return false }
        }
        return false
    }

    /// Recognizes error output produced when macOS Login Items or launchd
    /// refuses to load a disabled background service.
    static func isLaunchctlDisabledError(_ message: String) -> Bool {
        let markers = [
            disabledMarker,
            "Service is disabled",
            "Bootstrap failed: 125",
            "Bootstrap failed: 126",
            "Bootstrap failed: 78",
            "Domain does not support specified action",
        ]
        return markers.contains { message.contains($0) }
    }

    /// Parses `launchctl print system/<label>` output to tell whether a
    /// daemon instance is currently alive (e.g. owned by another login user).
    static func isServiceRunningInLaunchctlOutput(_ output: String) -> Bool {
        for line in output.split(whereSeparator: \.isNewline) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed == "state = running" { return true }
            if trimmed.hasPrefix("pid = "),
               let pid = Int(trimmed.dropFirst("pid = ".count).trimmingCharacters(in: .whitespaces)),
               pid > 0 {
                return true
            }
        }
        return false
    }

    /// True when at least one non-root process belonging to another login user
    /// is running the AlwaysConnect App binary (DESIGN §140.4).
    static func hasOtherUserApp(in processes: [ProcessEntry], selfUID: uid_t) -> Bool {
        processes.contains { entry in
            guard entry.uid != 0, entry.uid != selfUID else { return false }
            if let path = entry.path, !path.isEmpty {
                return path.hasSuffix("/Contents/MacOS/AlwaysConnect")
            }
            return entry.name == "AlwaysConnect"
        }
    }

    /// One-shot read-only check of system processes via `sysctl(KERN_PROC_ALL)`
    /// and `proc_pidpath` (no polling, no root required).
    static func otherUserAppRunning(selfUID: uid_t = geteuid()) -> Bool {
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_ALL]
        var size: size_t = 0
        guard sysctl(&mib, UInt32(mib.count), nil, &size, nil, 0) == 0, size > 0 else { return false }
        let capacity = size / MemoryLayout<kinfo_proc>.stride + 16
        var buffer = [kinfo_proc](repeating: kinfo_proc(), count: capacity)
        var actual = capacity * MemoryLayout<kinfo_proc>.stride
        guard sysctl(&mib, UInt32(mib.count), &buffer, &actual, nil, 0) == 0 else { return false }
        let count = actual / MemoryLayout<kinfo_proc>.stride
        var pathBuf = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        var entries: [ProcessEntry] = []
        for i in 0..<count {
            let info = buffer[i]
            let uid = info.kp_eproc.e_ucred.cr_uid
            guard uid != 0, uid != selfUID else { continue }
            let name = withUnsafeBytes(of: info.kp_proc.p_comm) { raw -> String in
                let bytes = raw.prefix { $0 != 0 }
                return String(decoding: bytes, as: UTF8.self)
            }
            guard name == "AlwaysConnect" else { continue }
            let pid = info.kp_proc.p_pid
            let len = proc_pidpath(pid, &pathBuf, UInt32(pathBuf.count))
            let path = len > 0 ? String(cString: pathBuf) : nil
            entries.append(ProcessEntry(uid: uid, name: name, path: path))
        }
        return hasOtherUserApp(in: entries, selfUID: selfUID)
    }

    /// Classifies why a signed App cannot reach the background service.
    ///
    /// Reporting `.usedByAnotherAccount` requires positive evidence of BOTH:
    /// 1. the XPC connection was immediately refused (invalidated), not merely
    ///    timed out or interrupted by a crash/hung service (e.g. SIGSTOP); and
    /// 2. another login user actually has an AlwaysConnect App process running.
    static func classifyUnavailable(
        isInstalled: Bool,
        matchesBundle: Bool,
        signedApp: Bool,
        disabledBySystem: Bool,
        serviceRunning: Bool,
        connectionRefused: Bool,
        otherUserAppRunning: Bool
    ) -> HelperUnavailableReason {
        if isInstalled && disabledBySystem {
            return .disabledInLoginItems
        }
        if isInstalled && matchesBundle && signedApp && serviceRunning
            && connectionRefused && otherUserAppRunning {
            return .usedByAnotherAccount
        }
        return .notRunning
    }

    /// True while the App bundle and its executable still exist at the path
    /// it was launched from (DESIGN §140.5).
    static func isBundlePresent(bundlePath: String, executablePath: String?) -> Bool {
        guard !bundlePath.isEmpty, let executablePath, !executablePath.isEmpty else { return false }
        let fm = FileManager.default
        return fm.fileExists(atPath: bundlePath) && fm.isExecutableFile(atPath: executablePath)
    }
}
