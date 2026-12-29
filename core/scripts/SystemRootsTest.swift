import Foundation
import Security

@main
enum SystemRootsTest {
    static func check(_ condition: @autoclosure () -> Bool, _ label: String) {
        guard condition() else {
            FileHandle.standardError.write(Data("FAIL \(label)\n".utf8))
            exit(1)
        }
        print("PASS \(label)")
    }

    static func main() throws {
        let args = CommandLine.arguments
        guard args.count == 6 else {
            fputs("usage: SystemRootsTest <ca.pem> <leaf.pem> <out-apple.pem> <out-merged.pem> <work-dir>\n", stderr)
            exit(2)
        }
        let caPEM = try Data(contentsOf: URL(fileURLWithPath: args[1]))
        let leafPEM = try Data(contentsOf: URL(fileURLWithPath: args[2]))
        let caDERs = SystemRoots.parsePEMCertificates(caPEM)
        let leafDERs = SystemRoots.parsePEMCertificates(leafPEM)
        check(caDERs.count == 1 && leafDERs.count == 1, "parsed test CA and leaf PEM certificates")
        let caDER = caDERs[0]
        let leafDER = leafDERs[0]

        check(SystemRoots.isCACertificate(caDER), "CA certificate is recognized as CA")
        check(!SystemRoots.isCACertificate(leafDER), "server leaf certificate is not treated as CA")

        let sslPolicy = SecPolicyCreateSSL(true, nil)
        let basicPolicy = SecPolicyCreateBasicX509()

        check(SystemRoots.adminTrustVerdict(settings: [], isCA: true) == .trustRoot,
              "empty admin trust array trusts CA root unconditionally")
        check(SystemRoots.adminTrustVerdict(settings: [], isCA: false) == .ignore,
              "empty admin trust array does not export non-CA leaf as a global root")
        check(SystemRoots.adminTrustVerdict(
                settings: [[kSecTrustSettingsPolicy as String: sslPolicy,
                            kSecTrustSettingsResult as String: NSNumber(value: SecTrustSettingsResult.trustRoot.rawValue)]],
                isCA: true) == .trustRoot,
              "admin SSL trustRoot accepts CA")
        check(SystemRoots.adminTrustVerdict(
                settings: [[kSecTrustSettingsPolicy as String: sslPolicy,
                            kSecTrustSettingsPolicyString as String: "only.example.test",
                            kSecTrustSettingsResult as String: NSNumber(value: SecTrustSettingsResult.trustRoot.rawValue)]],
                isCA: true) == .ignore,
              "hostname-scoped admin trust is not exported as a global CA")
        check(SystemRoots.adminTrustVerdict(
                settings: [[kSecTrustSettingsPolicy as String: basicPolicy,
                            kSecTrustSettingsResult as String: NSNumber(value: SecTrustSettingsResult.trustRoot.rawValue)]],
                isCA: true) == .ignore,
              "non-SSL admin policy is not exported for gateway TLS")
        check(SystemRoots.adminTrustVerdict(
                settings: [[kSecTrustSettingsPolicy as String: sslPolicy,
                            kSecTrustSettingsResult as String: NSNumber(value: SecTrustSettingsResult.trustRoot.rawValue)],
                           [kSecTrustSettingsPolicy as String: sslPolicy,
                            kSecTrustSettingsResult as String: NSNumber(value: SecTrustSettingsResult.deny.rawValue)]],
                isCA: true) == .deny,
              "admin deny overrides trustRoot")
        check(SystemRoots.adminTrustVerdict(
                settings: [[kSecTrustSettingsPolicy as String: sslPolicy,
                            kSecTrustSettingsResult as String: NSNumber(value: SecTrustSettingsResult.unspecified.rawValue)]],
                isCA: true) == .ignore,
              "admin unspecified does not add CA")

        let applePEM = SystemRoots.exportKeychainPEM(at: SystemRoots.appleRootsKeychain)
        check(applePEM != nil, "reads Apple built-in root certificates")
        let appleDERs = SystemRoots.parsePEMCertificates(applePEM!)
        check(appleDERs.count > 20, "built-in root bundle has \(appleDERs.count) certificates")

        let appleOnly = SystemRoots.mergePEM(systemRootDERs: appleDERs, adminTrustedDERs: [], adminDeniedDERs: [])
        let merged = SystemRoots.mergePEM(systemRootDERs: appleDERs, adminTrustedDERs: [caDER], adminDeniedDERs: [])
        let deniedFirst = SystemRoots.mergePEM(systemRootDERs: appleDERs, adminTrustedDERs: [caDER], adminDeniedDERs: [appleDERs[0], caDER])
        check(SystemRoots.parsePEMCertificates(merged).count == appleDERs.count + 1,
              "merged PEM includes Apple roots plus admin-trusted CA")
        check(SystemRoots.parsePEMCertificates(deniedFirst).count == appleDERs.count - 1,
              "admin deny removes both denied built-in and denied admin CA")

        // Refresh check: a watched keychain modified after the cached PEM triggers refresh.
        let work = URL(fileURLWithPath: args[5])
        let cached = work.appendingPathComponent("cached.pem")
        let watched = work.appendingPathComponent("System.keychain")
        try Data("ok".utf8).write(to: cached)
        try Data("k".utf8).write(to: watched)
        let earlier = Date(timeIntervalSinceNow: -120)
        let later = Date(timeIntervalSinceNow: -30)
        try FileManager.default.setAttributes([.modificationDate: later], ofItemAtPath: cached.path)
        try FileManager.default.setAttributes([.modificationDate: earlier], ofItemAtPath: watched.path)
        check(!SystemRoots.needsRefresh(file: cached, watchedPaths: [watched.path]),
              "fresh cache newer than watched keychain is reused")
        try FileManager.default.setAttributes([.modificationDate: Date(timeIntervalSinceNow: -5)], ofItemAtPath: watched.path)
        check(SystemRoots.needsRefresh(file: cached, watchedPaths: [watched.path]),
              "keychain updated after cache triggers refresh")

        try appleOnly.write(to: URL(fileURLWithPath: args[3]), options: .atomic)
        try merged.write(to: URL(fileURLWithPath: args[4]), options: .atomic)
    }
}
