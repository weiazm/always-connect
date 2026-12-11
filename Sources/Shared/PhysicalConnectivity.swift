import Foundation
import SystemConfiguration
import Darwin

/// Read-only physical service facts; a VPN default route cannot hide loss of
/// every en* router. No DNS request, location request or reachability poll.
enum PhysicalConnectivity {
    static func available() -> Bool {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0 else { return true } // Unknown is not offline.
        defer { freeifaddrs(head) }
        var active = Set<String>()
        var cursor = head
        while let entry = cursor {
            let item = entry.pointee
            let name = String(cString: item.ifa_name)
            let required = UInt32(IFF_UP | IFF_RUNNING)
            if name.hasPrefix("en"), item.ifa_flags & required == required {
                active.insert(name)
            }
            cursor = item.ifa_next
        }
        guard let store = SCDynamicStoreCreate(nil, "AlwaysConnect physical availability" as CFString, nil, nil),
              let keys = SCDynamicStoreCopyKeyList(store, "State:/Network/Service/[^/]+/IPv[46]" as CFString) as? [String]
        else { return true }
        return keys.contains { key in
            guard let service = SCDynamicStoreCopyValue(store, key as CFString) as? [String: Any],
                  let name = service["InterfaceName"] as? String, active.contains(name),
                  let router = service["Router"] as? String, !router.isEmpty else { return false }
            return true
        }
    }
}

/// The Mac's physical network (§28.1): the router of a wired/Wi-Fi
/// service, read from configd, so it is known also while our tunnel
/// holds the default route. The given interface wins when it still has
/// one; otherwise any other en* (Wi-Fi to Ethernet, a phone hotspot).
enum PhysicalNetwork {
    static func current(preferring interface: String) -> (gateway: String, interface: String)? {
        guard let store = SCDynamicStoreCreate(nil, "AlwaysConnect" as CFString, nil, nil),
              let keys = SCDynamicStoreCopyKeyList(store, "State:/Network/Service/[^/]+/IPv4" as CFString) as? [String]
        else { return nil }
        var found: [(gateway: String, interface: String)] = []
        for key in keys {
            guard let ipv4 = SCDynamicStoreCopyValue(store, key as CFString) as? [String: Any],
                  let name = ipv4["InterfaceName"] as? String, name.hasPrefix("en"),
                  let router = ipv4["Router"] as? String, isValidIPv4(router) else { continue }
            found.append((router, name))
        }
        return found.first { $0.interface == interface } ?? found.sorted { $0.interface < $1.interface }.first
    }
}

/// IPv4 dotted quad only.
func isValidIPv4(_ value: String) -> Bool {
    var v4 = in_addr()
    return inet_pton(AF_INET, value, &v4) == 1
}
