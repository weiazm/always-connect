import AppKit
import Darwin
import SystemConfiguration

/// Other VPNs and proxies on this Mac (DESIGN.md §27.2): Clash, sing-box
/// and the like. Two VPNs that each take over all traffic (TUN mode)
/// fight over the default route and DNS;
/// a proxy in system-proxy mode coexists. Nothing here blocks or changes
/// anything: it only says what it sees, so the user knows why the
/// network misbehaves and what to switch off.
struct NeighborNotice: Equatable {
    enum Level { case info, warning }
    let level: Level
    let text: String
}

enum NetworkNeighbors {
    /// What the checks saw; filled by `observe()`, pure input to `notices`.
    struct Observation {
        var defaultInterface: String?
        /// Our own session is up (its tunnel may be the default route).
        var oursActive: Bool
        var apps: [String]
        var systemProxy: SystemProxy?
        var port53Busy: Bool
    }

    struct SystemProxy: Equatable {
        var label: String
        /// Set to a program on this Mac that no longer listens (§135.4).
        var gone = false
    }

    /// Known VPN / proxy clients, by bundle identifier prefix or name.
    static let knownApps: [(match: String, name: String)] = [
        ("com.west2online.ClashX", "ClashX"), ("com.metacubex.ClashX", "ClashX Meta"),
        ("io.github.clash-verge-rev", "Clash Verge"), ("com.clash-verge", "Clash Verge"),
        ("party.mihomo", "Mihomo Party"), ("com.follow.clash", "FlClash"),
        ("io.nekohasekai.sfavt", "sing-box"), ("io.nekohasekai.sfa", "sing-box"),
        ("com.nssurge.surge-mac", "Surge"), ("com.stash.stash-mac", "Stash"),
        ("com.v2rayu", "V2rayU"), ("com.yanue.V2rayU", "V2rayU"),
        ("com.crossutility.quantumult-x", "Quantumult X"), ("com.shadowrocket", "Shadowrocket"),
        ("net.tunnelblick", "Tunnelblick"), ("com.wireguard.macos", "WireGuard"),
    ]
    static func notices(_ o: Observation) -> [NeighborNotice] {
        var out: [NeighborNotice] = []
        let names = o.apps.joined(separator: "、")
        if let tun = o.defaultInterface, tun.hasPrefix("utun"), !o.oursActive {
            let who = names.isEmpty ? "另一个 VPN" : names
            out.append(NeighborNotice(level: .warning,
                text: "\(who) 正在接管全部流量（\(tun)），和 Cisco 会互相抢网络。连接前请先关掉它的 TUN/增强模式。"))
        } else if !names.isEmpty {
            out.append(NeighborNotice(level: .info,
                text: "检测到 \(names) 在运行：只开系统代理可以共存；TUN/增强模式会和 Cisco 抢网络，请关掉。"))
        }
        if o.port53Busy, !o.oursActive {
            out.append(NeighborNotice(level: .warning,
                text: "本机 53 端口被其他程序占用（常见于 Clash 的 DNS）：连上后分流直连和分流代理会暂停，其余照常走 Cisco。"))
        }
        if let proxy = o.systemProxy, proxy.gone {
            out.append(NeighborNotice(level: .warning,
                text: "系统设置里的代理（\(proxy.label)）没有在运行，浏览器会打不开网页。请在「系统设置 → 网络 → 详细信息 → 代理」里关掉它，或重新打开那个代理软件。"))
        } else if let proxy = o.systemProxy, names.isEmpty {
            out.append(NeighborNotice(level: .info,
                text: "系统代理已开（\(proxy.label)），可以和 Cisco 共存；浏览器走这个代理，分流和出口保护的规则对它不生效。"))
        }
        return out
    }

    /// Reads the Mac's current state. Cheap enough for each panel open.
    static func observe(oursActive: Bool, proxyOnlyManagesDNS: Bool) -> Observation {
        Observation(defaultInterface: defaultInterface(), oursActive: oursActive,
                    apps: runningClients(), systemProxy: systemProxy(),
                    port53Busy: (oursActive || proxyOnlyManagesDNS) ? false : port53Busy())
    }

    private static func runningClients() -> [String] {
        var names: [String] = []
        for app in NSWorkspace.shared.runningApplications {
            let id = app.bundleIdentifier ?? ""
            if let hit = knownApps.first(where: { id.hasPrefix($0.match) }), !names.contains(hit.name) {
                names.append(hit.name)
            }
        }
        // Rust reads executable paths once, so the managed Hysteria client
        // can coexist with an independently running copy of the same name.
        if let raw = ac_neighbor_daemons() {
            defer { neighbor_string_free(raw) }
            for daemon in String(cString: raw).split(separator: ",").map(String.init) where !names.contains(daemon) {
                names.append(daemon)
            }
        }
        return names
    }

    private static func defaultInterface() -> String? {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/sbin/route")
        p.arguments = ["-n", "get", "default"]
        guard let pipe = PrivatePipe() else { return nil }
        p.standardOutput = pipe.fileHandleForWriting
        p.standardError = FileHandle.nullDevice
        guard (try? p.run()) != nil else { return nil }
        try? pipe.fileHandleForWriting.close()
        let out = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        p.waitUntilExit()
        for line in out.split(separator: "\n") {
            let t = line.trimmingCharacters(in: .whitespaces)
            if t.hasPrefix("interface:") {
                return t.dropFirst("interface:".count).trimmingCharacters(in: .whitespaces)
            }
        }
        return nil
    }

    static func systemProxy() -> SystemProxy? {
        guard let proxies = SCDynamicStoreCopyProxies(nil) as? [String: Any] else { return nil }
        return systemProxy(from: proxies) { ac_loopback_listens(UInt32($0)) }
    }

    static func systemProxy(from proxies: [String: Any], listens: (UInt16) -> Bool) -> SystemProxy? {
        for (enable, host, port, label) in [
            (kSCPropNetProxiesHTTPEnable, kSCPropNetProxiesHTTPProxy, kSCPropNetProxiesHTTPPort, "HTTP"),
            (kSCPropNetProxiesHTTPSEnable, kSCPropNetProxiesHTTPSProxy, kSCPropNetProxiesHTTPSPort, "HTTPS"),
            (kSCPropNetProxiesSOCKSEnable, kSCPropNetProxiesSOCKSProxy, kSCPropNetProxiesSOCKSPort, "SOCKS"),
        ] where (proxies[enable as String] as? Int) == 1 {
            let h = proxies[host as String] as? String ?? "?"
            let p = proxies[port as String] as? Int
            let local = ["127.0.0.1", "localhost", "::1"].contains(h)
            let gone = local && p.flatMap { UInt16(exactly: $0) }.map { !listens($0) } ?? false
            return SystemProxy(label: "\(label) \(h)" + (p.map { ":\($0)" } ?? ""), gone: gone)
        }
        if (proxies[kSCPropNetProxiesProxyAutoConfigEnable as String] as? Int) == 1 {
            let raw = (proxies[kSCPropNetProxiesProxyAutoConfigURLString as String] as? String)?
                .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            if let url = URL(string: raw), let host = url.host?.lowercased(),
               ["127.0.0.1", "localhost", "::1"].contains(host) {
                let port = url.port ?? (url.scheme?.lowercased() == "https" ? 443 : 80)
                let gone = UInt16(exactly: port).map { !listens($0) } ?? false
                return SystemProxy(label: "自动配置脚本 \(host):\(port)", gone: gone)
            }
            return SystemProxy(label: "自动配置脚本", gone: false)
        }
        return nil
    }

    /// Whether something already answers DNS on 127.0.0.1:53 (our
    /// forwarder's address) while our session is down: a single query
    /// with a short wait. (A test bind cannot tell: a normal user may
    /// not bind port 53 at all, EACCES.)
    private static func port53Busy() -> Bool {
        ac_loopback_dns_busy(53, 500)
    }
}

/// A loopback connection answers or is refused at once.
@_silgen_name("ac_loopback_listens")
private func ac_loopback_listens(_ port: UInt32) -> Bool
@_silgen_name("ac_loopback_dns_busy")
private func ac_loopback_dns_busy_c32(_ port: UInt32, _ timeoutMilliseconds: UInt32) -> Bool
/// Bool and 8/16-bit values cross to Rust as 32-bit integers (DESIGN.md §79.5).
private func ac_loopback_dns_busy(_ port: UInt16, _ timeoutMilliseconds: UInt32) -> Bool { ac_loopback_dns_busy_c32(UInt32(port), timeoutMilliseconds) }

@_silgen_name("ac_neighbor_daemons") private func ac_neighbor_daemons() -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_string_free") private func neighbor_string_free(_ s: UnsafeMutablePointer<CChar>?)
