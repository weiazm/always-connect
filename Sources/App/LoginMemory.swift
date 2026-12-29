import Foundation

/// The gateway addresses seen for a server name, and the one the last
/// session used (§30.6): kept on this Mac only (UserDefaults), so a
/// reconnect keeps its address while it works and still has the others
/// when DNS is unreachable during a drop.
enum GatewayMemory {
    private static let key = "AlwaysConnectGatewayAddresses"

    static func load(_ host: String) -> (last: String?, addresses: [String]) {
        let all = UserDefaults.standard.dictionary(forKey: key) as? [String: [String]] ?? [:]
        let list = all[host] ?? []
        // First entry: the last used one; then every known address.
        return (list.first, Array(list.dropFirst()))
    }

    static func save(_ host: String, last: String, addresses: [String]) {
        var all = UserDefaults.standard.dictionary(forKey: key) as? [String: [String]] ?? [:]
        var unique: [String] = []
        for item in [last] + addresses where isValidIPv4Address(item) && !unique.contains(item) {
            unique.append(item)
        }
        all[host] = [last] + unique
        UserDefaults.standard.set(all, forKey: key)
    }

    static func forget(_ host: String, address: String) {
        var all = UserDefaults.standard.dictionary(forKey: key) as? [String: [String]] ?? [:]
        guard let list = all[host], !list.isEmpty else { return }
        let remaining = Array(list.dropFirst()).filter { $0 != address }
        if let next = (list.first == address ? remaining.first : list.first) {
            all[host] = [next] + remaining
        } else {
            all.removeValue(forKey: host)
        }
        UserDefaults.standard.set(all, forKey: key)
    }
}

/// Remembers the issuer and subject digests of the client certificate that last
/// succeeded on this Mac (DESIGN.md §137, F-15), so a newer unrelated company
/// certificate (e.g. Wi-Fi) does not steal automatic selection.
enum CertificateMemory {
    private static let key = "AlwaysConnectLastLoginCertificate"

    /// Exact host match only (no `*` fallback): true iff this gateway previously
    /// succeeded with a client certificate (F-11).
    static func loadExact(_ host: String) -> CertificateRelay.IssuerSubject? {
        guard !host.isEmpty else { return nil }
        let all = UserDefaults.standard.dictionary(forKey: key) as? [String: [String]] ?? [:]
        guard let pair = all[host], pair.count == 2, !pair[0].isEmpty, !pair[1].isEmpty else { return nil }
        return CertificateRelay.IssuerSubject(issuer: pair[0], subject: pair[1])
    }

    static func load(_ host: String) -> CertificateRelay.IssuerSubject? {
        if let exact = loadExact(host) { return exact }
        let all = UserDefaults.standard.dictionary(forKey: key) as? [String: [String]] ?? [:]
        guard let pair = all["*"], pair.count == 2, !pair[0].isEmpty, !pair[1].isEmpty else { return nil }
        return CertificateRelay.IssuerSubject(issuer: pair[0], subject: pair[1])
    }

    static func remember(_ host: String, identity: CertificateRelay.IssuerSubject) {
        var all = UserDefaults.standard.dictionary(forKey: key) as? [String: [String]] ?? [:]
        let value = [identity.issuer, identity.subject]
        if !host.isEmpty { all[host] = value }
        all["*"] = value
        UserDefaults.standard.set(all, forKey: key)
    }
}
