import Darwin
import AppKit
import CoreGraphics
import Foundation

@objc private protocol AlwaysConnectHelperProtocol {
    func getStatus(withReply reply: @escaping (Int, String) -> Void)
    func readObservability(_ action: String, args: String, withReply reply: @escaping (String) -> Void)
}

@main
struct SystemCheck {
    static func isTestGuest() -> Bool {
        var virtual: Int32 = 0
        var size = MemoryLayout<Int32>.size
        let marker = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".alwaysconnect-test-guest")
        var info = stat()
        return getuid() != 0
            && sysctlbyname("kern.hv_vmm_present", &virtual, &size, nil, 0) == 0 && virtual == 1
            && lstat(marker.path, &info) == 0 && info.st_mode & S_IFMT == S_IFREG
            && info.st_uid == getuid() && info.st_mode & 0o777 == 0o600
            && (try? String(contentsOf: marker, encoding: .utf8)) == "alwaysconnect-test-guest\n"
    }

    static func menuButton() {
        let applicationPIDs = Set(NSRunningApplication.runningApplications(withBundleIdentifier: "com.alwaysconnect.app")
            .map(\.processIdentifier))
        let display = CGDisplayBounds(CGMainDisplayID())
        let windows = CGWindowListCopyWindowInfo(.optionOnScreenOnly, kCGNullWindowID) as? [[String: Any]] ?? []
        for row in windows {
            guard let pid = row[kCGWindowOwnerPID as String] as? pid_t, applicationPIDs.contains(pid),
                  let raw = row[kCGWindowBounds as String] as? [String: Any],
                  let bounds = CGRect(dictionaryRepresentation: raw as CFDictionary), bounds.minY < 8,
                  bounds.width >= 16, bounds.width <= 65, bounds.height >= 12, bounds.height <= 48 else { continue }
            print("\((bounds.midX - display.minX) / display.width) \((bounds.midY - display.minY) / display.height)")
            return
        }
        exit(2)
    }

    static func main() {
        let args = CommandLine.arguments
        if args.count >= 3, args[1] == "uninstall-script" {
            guard args[2].range(of: "^[a-fA-F0-9]{40}$", options: .regularExpression) != nil else { exit(2) }
            let requirement = #"identifier "com.alwaysconnect.app" and certificate leaf = H"\#(args[2])""#
            let extraArguments = Array(args.dropFirst(3))
            guard extraArguments.isEmpty || extraArguments == ["--dry-run"] else { exit(2) }
            print(RootBootstrap.script(bundle: "/Applications/AlwaysConnect.app", requirement: requirement,
                                       resource: "uninstall.sh", arguments: ["--user", "vmtest"] + extraArguments,
                                       helper: false))
            return
        }
        guard args.count == 2, isTestGuest() else { exit(2) }
        if args[1] == "menu-button" {
            menuButton()
            return
        }
        guard ["verify-helper-rejection", "verify-observability-rejection"].contains(args[1]) else { exit(2) }
        let link = NSXPCConnection(machServiceName: "com.alwaysconnect.app.helper", options: .privileged)
        link.remoteObjectInterface = NSXPCInterface(with: AlwaysConnectHelperProtocol.self)
        link.resume()
        let peer = link.remoteObjectProxyWithErrorHandler { _ in exit(0) } as? AlwaysConnectHelperProtocol
        guard let peer else { exit(2) }
        if args[1] == "verify-observability-rejection" {
            peer.readObservability("logs", args: "{}") { _ in exit(1) }
        } else {
            peer.getStatus { _, _ in exit(1) }
        }
        DispatchQueue.global().asyncAfter(deadline: .now() + 8) { exit(2) }
        withExtendedLifetime(link) { dispatchMain() }
    }
}
