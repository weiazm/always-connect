import Foundation
import SystemConfiguration
import Darwin

/// Read-only physical service facts; a VPN default route cannot hide loss of
/// every physical router. No DNS request, location request or reachability poll.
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
            if PhysicalNetwork.isPhysical(name), item.ifa_flags & required == required {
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

/// The Mac's physical network (§28.1): facts from configd, so they are known
/// also while our tunnel holds the default route. Which network and which
/// card is one rule in Rust (physical_path.rs, §134); nothing else decides.
enum PhysicalNetwork {
    typealias Service = (gateway: String, interface: String)

    /// Every service with a router, in the order the system prefers them.
    static func services() -> [Service] {
        guard let store = SCDynamicStoreCreate(nil, "AlwaysConnect" as CFString, nil, nil),
              let keys = SCDynamicStoreCopyKeyList(store, "State:/Network/Service/[^/]+/IPv4" as CFString) as? [String]
        else { return [] }
        let order = (SCDynamicStoreCopyValue(store, "Setup:/Network/Global/IPv4" as CFString) as? [String: Any])?["ServiceOrder"] as? [String] ?? []
        var found: [(rank: Int, service: Service)] = []
        for key in keys {
            guard let ipv4 = SCDynamicStoreCopyValue(store, key as CFString) as? [String: Any],
                  let name = ipv4["InterfaceName"] as? String,
                  let router = ipv4["Router"] as? String, isValidIPv4(router) else { continue }
            let id = key.split(separator: "/").dropLast().last.map(String.init) ?? ""
            found.append((order.firstIndex(of: id) ?? order.count, (router, name)))
        }
        return found.sorted { ($0.rank, $0.service.interface) < ($1.rank, $1.service.interface) }.map(\.service)
    }

    /// `router`: the network a running session is on; empty for a new one.
    static func current(keeping router: String = "") -> Service? {
        let services = services()
        let index = Int(ac_physical_choose(lines(services), router))
        return services.indices.contains(index) ? services[index] : nil
    }

    /// The network that `interface` is on, by the card in use there now.
    static func current(on interface: String) -> Service? {
        current(keeping: services().first { $0.interface == interface }?.gateway ?? "")
    }

    static func isPhysical(_ interface: String) -> Bool { ac_physical_interface(interface) != 0 }
    static func isPhysicalLan(_ interface: String, hasRouter: Bool) -> Bool {
        ac_physical_lan_interface(interface, hasRouter ? 1 : 0) != 0
    }

    /// Rust asks the same question from inside the service and from the
    /// connection script's `routes` command: give it the same facts.
    static func provideToCore() {
        ac_physical_provider { strdup(PhysicalNetwork.lines(PhysicalNetwork.services())) }
    }

    private static func lines(_ services: [Service]) -> String {
        services.map { "\($0.gateway)|\($0.interface)" }.joined(separator: "\n")
    }
}

@_silgen_name("ac_physical_choose")
private func ac_physical_choose(_ services: UnsafePointer<CChar>, _ keep: UnsafePointer<CChar>) -> Int32
@_silgen_name("ac_physical_interface")
private func ac_physical_interface(_ name: UnsafePointer<CChar>) -> UInt32
@_silgen_name("ac_physical_lan_interface")
private func ac_physical_lan_interface(_ name: UnsafePointer<CChar>, _ hasRouter: UInt32) -> UInt32
@_silgen_name("ac_physical_provider")
private func ac_physical_provider(_ provider: @convention(c) () -> UnsafeMutablePointer<CChar>?)

/// IPv4 dotted quad only.
func isValidIPv4(_ value: String) -> Bool {
    var v4 = in_addr()
    return inet_pton(AF_INET, value, &v4) == 1
}
