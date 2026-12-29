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

    /// Classifies why a signed App cannot reach the background service after
    /// an XPC connection fails or is refused.
    static func classifyUnavailable(
        isInstalled: Bool,
        matchesBundle: Bool,
        signedApp: Bool,
        disabledBySystem: Bool,
        serviceRunning: Bool
    ) -> HelperUnavailableReason {
        if isInstalled && disabledBySystem {
            return .disabledInLoginItems
        }
        if isInstalled && matchesBundle && signedApp && serviceRunning {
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
