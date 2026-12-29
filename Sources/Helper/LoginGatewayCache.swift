import Foundation

/// Background-service bridge. The caller passes the service's trusted support
/// directory and records only the actual peer(s) of an established session.
enum LoginGatewayCache {
    static func lookup(in supportDir: URL, target: GatewayAddress) -> [String] {
        read(in: supportDir, target: target) ?? []
    }

    static func read(in supportDir: URL, target: GatewayAddress) -> [String]? {
        guard let raw = ac_login_cache_lookup(supportDir.path, target.host, target.port) else { return nil }
        defer { ac_login_cache_freeString(raw) }
        return String(cString: raw).split(separator: ",").map(String.init)
    }

    @discardableResult
    static func rememberConnected(in supportDir: URL, target: GatewayAddress, peer: String) -> Bool {
        ac_login_cache_remember(supportDir.path, target.host, target.port, peer)
    }

    @discardableResult
    static func rememberConnected(in supportDir: URL, target: GatewayAddress, peers: [String]) -> Bool {
        let joined = peers.filter { !$0.isEmpty }.joined(separator: ",")
        guard !joined.isEmpty else { return false }
        return ac_login_cache_remember(supportDir.path, target.host, target.port, joined)
    }

    @discardableResult
    static func forget(in supportDir: URL, target: GatewayAddress, peer: String) -> Bool {
        ac_login_cache_forget(supportDir.path, target.host, target.port, peer)
    }

    /// Parses a prepared candidate (`<ip[,ip2...]>[@<landing-host[:port]>]`).
    /// Every peer must pass `isValidPeer`, and any redirected landing host must stay on `defaultTarget.port`.
    static func parsePreparedCandidate(_ candidate: String, defaultTarget: GatewayAddress,
                                       isValidPeer: (String) -> Bool) -> (peer: String, peers: [String], target: GatewayAddress)? {
        let parts = candidate.split(separator: "@", maxSplits: 2, omittingEmptySubsequences: false)
        guard let first = parts.first, parts.count <= 2 else { return nil }
        var peers: [String] = []
        for raw in first.split(separator: ",", omittingEmptySubsequences: false) {
            let ip = String(raw).trimmingCharacters(in: .whitespaces)
            guard isValidPeer(ip) else { return nil }
            if !peers.contains(ip) { peers.append(ip) }
        }
        guard let primary = peers.first else { return nil }
        let limited = Array(peers.prefix(8))
        guard parts.count == 2 else { return (primary, limited, defaultTarget) }
        guard let landing = GatewayAddress(String(parts[1])), landing.port == defaultTarget.port else { return nil }
        return (primary, limited, landing)
    }
}

@_silgen_name("ac_login_cache_lookup")
private func ac_login_cache_lookup_c32(_ directory: UnsafePointer<CChar>, _ host: UnsafePointer<CChar>, _ port: UInt32) -> UnsafeMutablePointer<CChar>?
/// Bool and 8/16-bit values cross to Rust as 32-bit integers (DESIGN.md §79.5).
private func ac_login_cache_lookup(_ directory: UnsafePointer<CChar>, _ host: UnsafePointer<CChar>, _ port: UInt16) -> UnsafeMutablePointer<CChar>? { ac_login_cache_lookup_c32(directory, host, UInt32(port)) }
@_silgen_name("ac_login_cache_remember")
private func ac_login_cache_remember_c32(_ directory: UnsafePointer<CChar>, _ host: UnsafePointer<CChar>, _ port: UInt32, _ address: UnsafePointer<CChar>) -> Bool
/// Bool and 8/16-bit values cross to Rust as 32-bit integers (DESIGN.md §79.5).
private func ac_login_cache_remember(_ directory: UnsafePointer<CChar>, _ host: UnsafePointer<CChar>, _ port: UInt16, _ address: UnsafePointer<CChar>) -> Bool { ac_login_cache_remember_c32(directory, host, UInt32(port), address) }
@_silgen_name("ac_login_cache_forget")
private func ac_login_cache_forget_c32(_ directory: UnsafePointer<CChar>, _ host: UnsafePointer<CChar>, _ port: UInt32, _ address: UnsafePointer<CChar>) -> Bool
/// Bool and 8/16-bit values cross to Rust as 32-bit integers (DESIGN.md §79.5).
private func ac_login_cache_forget(_ directory: UnsafePointer<CChar>, _ host: UnsafePointer<CChar>, _ port: UInt16, _ address: UnsafePointer<CChar>) -> Bool { ac_login_cache_forget_c32(directory, host, UInt32(port), address) }
@_silgen_name("ac_string_free")
private func ac_login_cache_freeString(_ text: UnsafeMutablePointer<CChar>)
