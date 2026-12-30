import Foundation

@main struct PrivilegedBundleTest {
    static func main() throws {
        let bundle = "/example/a ' quoted/AlwaysConnect.app"
        let requirement = "identifier \"com.alwaysconnect.app\" and certificate leaf = H\"0123456789abcdef0123456789abcdef01234567\""
        let script = PrivilegedBundle.bootstrap(bundle: bundle, requirement: requirement,
                                               resource: "dev-helper.sh", arguments: ["install"], helper: true)
        let copy = script.range(of: "/usr/bin/ditto ")!
        let verify = script.range(of: "/usr/bin/codesign --verify --strict --deep -R=")!
        let execute = script.range(of: "/bin/bash \"$app/Contents/Resources/dev-helper.sh\"")!
        precondition(copy.lowerBound < verify.lowerBound && verify.lowerBound < execute.lowerBound)
        precondition(script.contains("umask 077") && script.contains("/bin/chmod 700 \"$stage\""))
        precondition(script.contains(PrivilegedBundle.shellQuoted(bundle)))
        precondition(script.contains(PrivilegedBundle.shellQuoted(requirement)))
        precondition(script.contains("\"$app/Contents/Library/LaunchDaemons/AlwaysConnectHelper\""))
        precondition(script.contains("exit 1"))
        let output = URL(fileURLWithPath: CommandLine.arguments[1])
        try script.write(to: output, atomically: true, encoding: .utf8)
        // §69.11: the service's own update adds the version check after the
        // certificate check and before anything from the snapshot runs.
        let update = RootBootstrap.script(bundle: bundle, requirement: requirement, resource: "dev-helper.sh",
                                          arguments: ["install"], helper: true, minimumVersion: "0.2.9")
        let pinned = update.range(of: "/usr/bin/codesign --verify --strict --deep -R=")!
        let versioned = update.range(of: "不能换成比已装版本更旧的版本")!
        let runs = update.range(of: "/bin/bash \"$app/Contents/Resources/dev-helper.sh\"")!
        precondition(pinned.lowerBound < versioned.lowerBound && versioned.lowerBound < runs.lowerBound)
        precondition(!script.contains("不能换成比已装版本更旧的版本"), "the password path keeps no version floor")
        try update.write(to: URL(fileURLWithPath: CommandLine.arguments[2]), atomically: true, encoding: .utf8)
        // The fragment alone, with the floor from the environment (harness).
        try RootBootstrap.versionCheck(minimum: "MIN_PLACEHOLDER")
            .replacingOccurrences(of: "'MIN_PLACEHOLDER'", with: "\"$MIN\"")
            .write(to: URL(fileURLWithPath: CommandLine.arguments[3]), atomically: true, encoding: .utf8)
        // Compile the complete AppleScript, including both shell and AppleScript
        // quoting. Never execute it or request administrator authorization.
        let source = "do shell script " + PrivilegedBundle.appleScriptString("/bin/bash -c " + PrivilegedBundle.shellQuoted(script))
            + " with prompt " + PrivilegedBundle.appleScriptString("包含 \"引号\" 的提示") + " with administrator privileges"
        var error: NSDictionary?
        guard let appleScript = NSAppleScript(source: source), appleScript.compileAndReturnError(&error) else {
            fputs("FAIL AppleScript compilation\n", stderr); exit(1)
        }
        // §140.3 & §140.5: recovery prefers the verified root-private installed
        // reset-network.sh (zero disk copy, survives moved App), verified by leaf pin.
        let leafPin = RootBootstrap.leafPinRequirement(from: requirement)
        precondition(leafPin == "certificate leaf = H\"0123456789abcdef0123456789abcdef01234567\"")
        precondition(RootBootstrap.leafPinRequirement(from: "identifier \"com.alwaysconnect.app\"") == nil)
        let recover = PrivilegedBundle.recoverBootstrap(bundle: bundle, requirement: requirement, arguments: ["--from-app"])
        let verifyHelper = recover.range(of: "/usr/bin/codesign --verify --strict -R='certificate leaf = H\"0123456789abcdef0123456789abcdef01234567\"' \"$helper\"")!
        let checkInstalled = recover.range(of: "exec /bin/bash \"$installed\" '--from-app' 2>&1")!
        let markerInstalled = recover.range(of: "printf '%s\\n' 'AC_RESET_STARTED=1'")!
        precondition(verifyHelper.lowerBound < markerInstalled.lowerBound && markerInstalled.lowerBound < checkInstalled.lowerBound)
        let tailInstalled = recover.range(of: "\nrun_verified_installed\n")!
        let tailSnapshot = recover.range(of: "\nrun_verified_snapshot", range: tailInstalled.upperBound..<recover.endIndex)!
        precondition(tailInstalled.lowerBound < tailSnapshot.lowerBound)
        // §153.4 (low item 4): when the installed helper is older than the running
        // App, prefer the verified bundled snapshot first and fall back to the
        // installed root-private copy only when SNAPSHOT_UNAVAILABLE=1 (never via
        // `||`, which disables set -e inside functions, and never using exit code 2).
        let recoverNewer = PrivilegedBundle.recoverBootstrap(
            bundle: bundle, requirement: requirement, arguments: ["--from-app"], preferInstalled: false)
        precondition(!recoverNewer.contains("run_verified_snapshot ||"), "must never invoke run_verified_snapshot on LHS of ||")
        let newerSnap = recoverNewer.range(of: "\nrun_verified_snapshot\n")!
        let newerFallback = recoverNewer.range(of: "if [ \"$SNAPSHOT_UNAVAILABLE\" = 1 ]; then\n    run_verified_installed\n", range: newerSnap.upperBound..<recoverNewer.endIndex)!
        precondition(newerSnap.lowerBound < newerFallback.lowerBound)
        precondition(recoverNewer.contains("echo 'App 副本签名校验失败或签名证书不符，已停止。请重新下载可信版本。' >&2\n        exit 1"))
        if CommandLine.arguments.count > 4 {
            try recover.write(to: URL(fileURLWithPath: CommandLine.arguments[4]), atomically: true, encoding: .utf8)
        }
        if CommandLine.arguments.count > 5 {
            try recoverNewer.write(to: URL(fileURLWithPath: CommandLine.arguments[5]), atomically: true, encoding: .utf8)
        }
        if CommandLine.arguments.count > 6 {
            let sim = CommandLine.arguments[6]
            let simRecover = RootBootstrap.recoverScript(
                bundle: "\(sim)/App.app",
                requirement: requirement,
                arguments: ["--from-app"],
                preferInstalled: false,
                supportPath: "\(sim)/support",
                fallbackDirPath: "\(sim)/support/network-fallback",
                resetScriptPath: "\(sim)/support/network-fallback/reset-network.sh",
                helperBinaryPath: "\(sim)/helper"
            )
            try simRecover.write(to: URL(fileURLWithPath: "\(sim)/recover-sim.sh"), atomically: true, encoding: .utf8)
        }
        print("PASS copy/verify/execute ordering, private staging, recover fast-path & upgrade preference, shell and AppleScript quoting")
    }
}
