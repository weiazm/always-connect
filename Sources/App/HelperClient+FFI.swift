import Foundation

@_silgen_name("ac_gateway_system_bootstrap")
func ac_gateway_system_bootstrap(_ held: Int32) -> Bool
@_silgen_name("ac_gateway_literal")
func ac_gateway_literal(_ host: UnsafePointer<CChar>) -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_cisco_release_session")
func ac_cisco_release_session() -> UInt32
@_silgen_name("ac_login_direct_route")
func ac_login_direct_route() -> Bool

/// Where the last protected login went, kept in memory for ten minutes once
/// the gateway got as far as the second step (§132).
struct ReachedGateway {
    typealias Place = (server: String, address: String, landing: String?)
    private static let lifetime: TimeInterval = 600
    private var offered: Place?
    private var confirmed: (place: Place, at: Date)?

    mutating func offer(_ address: String?, server: String, landing: String?) {
        offered = address.map { (server, $0, landing) }
    }

    mutating func confirm(now: Date = Date()) {
        if let offered { confirmed = (offered, now) }
    }

    func recent(for server: String, now: Date = Date()) -> Place? {
        guard let confirmed, confirmed.place.server == server,
              (0..<Self.lifetime).contains(now.timeIntervalSince(confirmed.at)) else { return nil }
        return confirmed.place
    }
}
