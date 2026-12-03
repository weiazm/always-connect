import Foundation

/// Read macOS interface counters for the active session.
enum SystemChecks {
    /// Bytes in/out on the named interface via getifaddrs, or (0, 0)
    /// when the interface is absent.
    static func interfaceBytes(_ name: String) -> (Int64, Int64) {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0, let start = head else { return (0, 0) }
        defer { freeifaddrs(start) }
        var cursor: UnsafeMutablePointer<ifaddrs>? = start
        while let current = cursor {
            let ifa = current.pointee
            if let cName = ifa.ifa_name, String(cString: cName) == name,
               let data = ifa.ifa_data {
                let stats = data.assumingMemoryBound(to: if_data.self).pointee
                return (Int64(stats.ifi_ibytes), Int64(stats.ifi_obytes))
            }
            cursor = ifa.ifa_next
        }
        return (0, 0)
    }
}
