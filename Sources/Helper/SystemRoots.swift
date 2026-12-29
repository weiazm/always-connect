import Foundation
import Security

/// Root certificates as a PEM file for direct openconnect's `--cafile`
/// (DESIGN.md §27.3, §137 F-17): Apple's built-in roots plus CA certificates
/// in `/Library/Keychains/System.keychain` explicitly trusted by an
/// administrator (`SecTrustSettingsDomain.admin`). Never trusts user-domain
/// certificates or turns off verification.
enum SystemRoots {
    static let appleRootsKeychain = "/System/Library/Keychains/SystemRootCertificates.keychain"
    static let systemKeychain = "/Library/Keychains/System.keychain"
    static let adminTrustPlist = "/Library/Security/Trust Settings/Admin.plist"
    static let maxAge: TimeInterval = 86_400

    enum AdminTrustVerdict: Equatable {
        case trustRoot
        case deny
        case ignore
    }

    static func ensure(supportDir: URL) -> String? {
        let file = supportDir.appendingPathComponent("system-roots.pem")
        let fm = FileManager.default
        if !needsRefresh(file: file, watchedPaths: [systemKeychain, adminTrustPlist]) {
            return file.path
        }
        guard let applePEM = exportKeychainPEM(at: appleRootsKeychain) else {
            return fm.fileExists(atPath: file.path) ? file.path : nil
        }
        let appleDERs = parsePEMCertificates(applePEM)
        guard !appleDERs.isEmpty else {
            return fm.fileExists(atPath: file.path) ? file.path : nil
        }
        let systemKeychainDERs = Set(exportKeychainPEM(at: systemKeychain).map(parsePEMCertificates) ?? [])
        let (adminTrusted, adminDenied) = adminTrustChanges(systemKeychainDERs: systemKeychainDERs)
        let merged = mergePEM(systemRootDERs: appleDERs,
                              adminTrustedDERs: adminTrusted,
                              adminDeniedDERs: adminDenied)
        guard merged.count > 1000 else {
            return fm.fileExists(atPath: file.path) ? file.path : nil
        }
        try? fm.createDirectory(at: supportDir, withIntermediateDirectories: true)
        guard (try? merged.write(to: file, options: .atomic)) != nil else { return nil }
        return file.path
    }

    static func needsRefresh(file: URL, watchedPaths: [String], now: Date = Date()) -> Bool {
        let fm = FileManager.default
        guard let fileDate = (try? fm.attributesOfItem(atPath: file.path))?[.modificationDate] as? Date,
              now.timeIntervalSince(fileDate) < maxAge,
              now.timeIntervalSince(fileDate) >= 0 else {
            return true
        }
        for path in watchedPaths {
            if let watchedDate = (try? fm.attributesOfItem(atPath: path))?[.modificationDate] as? Date,
               watchedDate > fileDate {
                return true
            }
        }
        return false
    }

    static func exportKeychainPEM(at path: String) -> Data? {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/security")
        p.arguments = ["find-certificate", "-a", "-p", path]
        guard let pipe = PrivatePipe() else { return nil }
        p.standardOutput = pipe.fileHandleForWriting
        p.standardError = FileHandle.nullDevice
        guard (try? p.run()) != nil else { return nil }
        try? pipe.fileHandleForWriting.close()
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        return p.terminationStatus == 0 ? data : nil
    }

    static func parsePEMCertificates(_ data: Data) -> [Data] {
        let text = String(decoding: data, as: UTF8.self)
        let begin = "-----BEGIN CERTIFICATE-----"
        let end = "-----END CERTIFICATE-----"
        var out: [Data] = []
        var cursor = text.startIndex
        while let startRange = text.range(of: begin, range: cursor..<text.endIndex),
              let endRange = text.range(of: end, range: startRange.upperBound..<text.endIndex) {
            let body = text[startRange.upperBound..<endRange.lowerBound]
                .components(separatedBy: .whitespacesAndNewlines)
                .joined()
            if let der = Data(base64Encoded: body), !der.isEmpty {
                out.append(der)
            }
            cursor = endRange.upperBound
        }
        return out
    }

    static func isCACertificate(_ der: Data) -> Bool {
        guard let cert = SecCertificateCreateWithData(nil, der as CFData),
              let values = SecCertificateCopyValues(cert, [kSecOIDBasicConstraints] as CFArray, nil) as? [String: Any],
              let bc = values[kSecOIDBasicConstraints as String] as? [String: Any],
              let fields = bc[kSecPropertyKeyValue as String] as? [[String: Any]] else {
            return false
        }
        for field in fields {
            if let label = field[kSecPropertyKeyLabel as String] as? String,
               label == "Certificate Authority",
               let value = field[kSecPropertyKeyValue as String] as? String {
                return value.caseInsensitiveCompare("Yes") == .orderedSame
            }
        }
        return false
    }

    /// Evaluates one certificate's admin-domain `SecTrustSettings` array for
    /// unrestricted SSL server verification.
    static func adminTrustVerdict(settings: [[String: Any]], isCA: Bool) -> AdminTrustVerdict {
        // Per Apple Security.framework docs, an empty array in a trust domain
        // means unconditional kSecTrustSettingsResultTrustRoot ("Always Trust").
        if settings.isEmpty {
            return isCA ? .trustRoot : .ignore
        }
        let sslOid = kSecPolicyAppleSSL as String
        var sawTrustRoot = false
        var sawDeny = false
        for entry in settings {
            // Skip hostname-scoped overrides: a CA file cannot enforce a host restriction.
            if let policyString = entry[kSecTrustSettingsPolicyString as String] as? String,
               !policyString.isEmpty {
                continue
            }
            if let rawPolicy = entry[kSecTrustSettingsPolicy as String] {
                let policy = rawPolicy as! SecPolicy
                guard let props = SecPolicyCopyProperties(policy) as? [String: Any],
                      let oid = props[kSecPolicyOid as String] as? String,
                      oid == sslOid else {
                    continue
                }
            }
            let rawResult = (entry[kSecTrustSettingsResult as String] as? NSNumber)?.uint32Value
                ?? SecTrustSettingsResult.trustRoot.rawValue
            if rawResult == SecTrustSettingsResult.deny.rawValue {
                sawDeny = true
            } else if rawResult == SecTrustSettingsResult.trustRoot.rawValue {
                sawTrustRoot = true
            }
        }
        if sawDeny { return .deny }
        if sawTrustRoot && isCA { return .trustRoot }
        return .ignore
    }

    /// Reads ONLY the `.admin` trust domain and admits a trusted CA only when
    /// it also lives in `/Library/Keychains/System.keychain`.
    static func adminTrustChanges(systemKeychainDERs: Set<Data>) -> (trusted: [Data], denied: Set<Data>) {
        var certsRef: CFArray?
        let status = SecTrustSettingsCopyCertificates(.admin, &certsRef)
        guard status == errSecSuccess, let certs = certsRef as? [SecCertificate] else {
            return ([], [])
        }
        var trusted: [Data] = []
        var denied = Set<Data>()
        for cert in certs {
            var settingsRef: CFArray?
            guard SecTrustSettingsCopyTrustSettings(cert, .admin, &settingsRef) == errSecSuccess else {
                continue
            }
            let settings = (settingsRef as? [[String: Any]]) ?? []
            let der = SecCertificateCopyData(cert) as Data
            switch adminTrustVerdict(settings: settings, isCA: isCACertificate(der)) {
            case .deny:
                denied.insert(der)
            case .trustRoot:
                if systemKeychainDERs.contains(der), !trusted.contains(der) {
                    trusted.append(der)
                }
            case .ignore:
                break
            }
        }
        return (trusted, denied)
    }

    static func mergePEM(systemRootDERs: [Data], adminTrustedDERs: [Data], adminDeniedDERs: Set<Data>) -> Data {
        var seen = Set<Data>()
        var combined = Data()
        for der in systemRootDERs where !adminDeniedDERs.contains(der) && seen.insert(der).inserted {
            appendPEM(der, to: &combined)
        }
        for der in adminTrustedDERs where !adminDeniedDERs.contains(der) && seen.insert(der).inserted {
            appendPEM(der, to: &combined)
        }
        return combined
    }

    private static func appendPEM(_ der: Data, to output: inout Data) {
        output.append(Data("-----BEGIN CERTIFICATE-----\n".utf8))
        let encoded = der.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        output.append(Data(encoded.utf8))
        if !encoded.hasSuffix("\n") {
            output.append(Data("\n".utf8))
        }
        output.append(Data("-----END CERTIFICATE-----\n".utf8))
    }
}
