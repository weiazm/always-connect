import Foundation

@_silgen_name("ac_proxy_link_parse")
private func ac_proxy_link_parse(_ bytes: UnsafePointer<CChar>, _ count: Int) -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_string_free")
private func proxy_routes_string_free(_ s: UnsafeMutablePointer<CChar>?)

/// A proxy and the sites that go through it (DESIGN.md §六十九, §七十). The rules
/// use the split list's syntax and parser (ListRule): names and site lists
/// pick the proxy before any DNS lookup; geoip and networks pick it from
/// the VPN DNS answer's address, and written networks are also routed so
/// connections straight to an address go through it.
struct ProxyRoute: Codable, Equatable, Identifiable {
    enum Kind: String, Codable, CaseIterable, Identifiable {
        case socks5, http, hysteria2
        var id: String { rawValue }
        var label: String {
            switch self {
            case .socks5: return "SOCKS5"
            case .http: return "HTTP"
            case .hysteria2: return "Hysteria2"
            }
        }
    }

    var id = UUID()
    var healthRevision: UUID?
    var healthKey: UUID { healthRevision ?? id }
    var name: String
    var kind: Kind
    var host: String
    var port: Int
    var sites: [String]
    var exceptions: [String]? = nil
    var dns: DNSOverride? = nil
    var enabled: Bool = true
    /// Username for SOCKS5/HTTP; the password is in the keychain.
    var username: String?
    /// Changes whenever the password (or Hysteria2 auth) is saved, so the App
    /// process reads the keychain again (once per run per password, §21.12).
    var passwordStamp: String?
    /// Hysteria2 port specification (e.g. "443", "443,5000-6000", "20000-50000").
    var hysteriaPorts: String?
    var sni: String?
    var pinSHA256: String?
    var obfs: String?
    /// Changes whenever the Hysteria2 obfs-password is saved in the vault.
    var obfsPasswordStamp: String?
    var ech: String?
    var upMbps: Int?
    var downMbps: Int?
    var hopSeconds: Int?

    var effectivePorts: String {
        if let p = hysteriaPorts, !p.isEmpty { return p }
        return port > 0 ? "\(port)" : "443"
    }

    var address: String {
        if kind == .hysteria2 { return "\(host):\(effectivePorts)" }
        return host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"
    }
    var rowSubtitle: String {
        if host.isEmpty { return "\(kind.label) · 还没填链接（导入的代理）" }
        if kind == .hysteria2 { return "Hysteria2 · \(host):\(effectivePorts)" }
        return ProxyLink.display(self).replacingOccurrences(of: "://", with: " · ")
    }
    var summary: String {
        let login = (username ?? "").isEmpty ? "" : " · 用户 \(username!)"
        return "\(kind.label) · \(address)\(login) · \(sites.count) 条规则"
    }
    /// The keychain item for this proxy's password.
    var keychainServer: String { "proxy-\(id.uuidString)" }

    static func validHost(_ host: String) -> Bool {
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_:")
        return !host.isEmpty && host.count <= 253 && host.unicodeScalars.allSatisfy(allowed.contains)
    }

    static func validPort(_ port: Int) -> Bool { (1...65535).contains(port) }

    /// Decoding is lenient so a future field never drops the user's list.
    init(id: UUID = UUID(), name: String, kind: Kind, host: String, port: Int, sites: [String], enabled: Bool = true,
         username: String? = nil, passwordStamp: String? = nil, hysteriaPorts: String? = nil, sni: String? = nil,
         pinSHA256: String? = nil, obfs: String? = nil, obfsPasswordStamp: String? = nil, ech: String? = nil,
         upMbps: Int? = nil, downMbps: Int? = nil, hopSeconds: Int? = nil) {
        self.id = id; self.name = name; self.kind = kind; self.host = host; self.port = port
        self.sites = sites; self.enabled = enabled; self.username = username; self.passwordStamp = passwordStamp
        self.hysteriaPorts = hysteriaPorts; self.sni = sni; self.pinSHA256 = pinSHA256; self.obfs = obfs
        self.obfsPasswordStamp = obfsPasswordStamp; self.ech = ech; self.upMbps = upMbps
        self.downMbps = downMbps; self.hopSeconds = hopSeconds
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(UUID.self, forKey: .id) ?? UUID()
        healthRevision = try c.decodeIfPresent(UUID.self, forKey: .healthRevision)
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        kind = (try? c.decodeIfPresent(Kind.self, forKey: .kind)) ?? .socks5
        host = try c.decodeIfPresent(String.self, forKey: .host) ?? ""
        port = try c.decodeIfPresent(Int.self, forKey: .port) ?? 0
        sites = try c.decodeIfPresent([String].self, forKey: .sites) ?? []
        exceptions = try c.decodeIfPresent([String].self, forKey: .exceptions)
        dns = try c.decodeIfPresent(DNSOverride.self, forKey: .dns)
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? true
        username = try c.decodeIfPresent(String.self, forKey: .username)
        passwordStamp = try c.decodeIfPresent(String.self, forKey: .passwordStamp)
        hysteriaPorts = try c.decodeIfPresent(String.self, forKey: .hysteriaPorts)
        sni = try c.decodeIfPresent(String.self, forKey: .sni)
        pinSHA256 = try c.decodeIfPresent(String.self, forKey: .pinSHA256)
        obfs = try c.decodeIfPresent(String.self, forKey: .obfs)
        obfsPasswordStamp = try c.decodeIfPresent(String.self, forKey: .obfsPasswordStamp)
        ech = try c.decodeIfPresent(String.self, forKey: .ech)
        upMbps = try c.decodeIfPresent(Int.self, forKey: .upMbps)
        downMbps = try c.decodeIfPresent(Int.self, forKey: .downMbps)
        hopSeconds = try c.decodeIfPresent(Int.self, forKey: .hopSeconds)
    }
}

/// Proxy passwords, read from the keychain at most once per run per saved
/// password (the stamp changes on every save).
enum ProxyPasswords {
    private static let lock = NSLock()
    private static var cache: [String: String] = [:]
    /// Stand-ins for the keychain (tests).
    static var read: (ProxyRoute) -> String? = { route in
        KeychainStore.read(server: route.keychainServer, username: "proxy")
    }
    static var readObfs: (ProxyRoute) -> String? = { route in
        KeychainStore.read(server: route.keychainServer, username: "proxy-obfs")
    }

    static func password(for route: ProxyRoute) -> String? {
        guard let stamp = route.passwordStamp else { return nil }
        if route.kind != .hysteria2, (route.username ?? "").isEmpty { return nil }
        let key = "\(route.id.uuidString)|\(stamp)"
        lock.lock(); defer { lock.unlock() }
        if let known = cache[key] { return known }
        guard let value = read(route), !value.isEmpty else { return nil }
        cache[key] = value
        return value
    }

    static func obfsPassword(for route: ProxyRoute) -> String? {
        guard route.kind == .hysteria2, let stamp = route.obfsPasswordStamp, !(route.obfs ?? "").isEmpty else { return nil }
        let key = "\(route.id.uuidString)|obfs|\(stamp)"
        lock.lock(); defer { lock.unlock() }
        if let known = cache[key] { return known }
        guard let value = readObfs(route), !value.isEmpty else { return nil }
        cache[key] = value
        return value
    }

    static func save(_ password: String, for route: ProxyRoute) -> Bool {
        KeychainStore.save(server: route.keychainServer, username: "proxy", password: password)
    }

    static func saveObfs(_ password: String, for route: ProxyRoute) -> Bool {
        KeychainStore.save(server: route.keychainServer, username: "proxy-obfs", password: password)
    }

    static func deleteObfs(for route: ProxyRoute) {
        _ = KeychainStore.delete(server: route.keychainServer, username: "proxy-obfs")
    }

    static func delete(for route: ProxyRoute) {
        _ = KeychainStore.delete(server: route.keychainServer, username: "proxy")
        _ = KeychainStore.delete(server: route.keychainServer, username: "proxy-obfs")
    }
}

/// RFC 3986 unreserved characters stay; everything else is %XX, so a
/// value never contains a space or another field's separator.
func proxyFieldEncode(_ value: String) -> String {
    let unreserved = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~")
    return value.unicodeScalars.map { scalar in
        unreserved.contains(scalar) ? String(scalar) : String(scalar).utf8.map { String(format: "%%%02X", $0) }.joined()
    }.joined()
}

extension ProxyRoute {
    /// "<kind> <host> <port> [<user> <password>]" or
    /// "hysteria2 <host> <ports> auth=<enc> ..." as the Rust core reads it.
    /// An invalid address still declares the proxy (it is refused there):
    /// its sites must not fall back to another path.
    func serverLine(password: String?, obfsPassword: String? = nil) -> String {
        if kind == .hysteria2 {
            let safeHost = Self.validHost(host) && !host.contains(":") ? proxyFieldEncode(host) : "invalid"
            let ports = proxyFieldEncode(effectivePorts)
            let auth = (password ?? "").isEmpty ? "%00" : proxyFieldEncode(password!)
            var parts = ["hysteria2", safeHost, ports, "auth=\(auth)"]
            if let sni, !sni.isEmpty { parts.append("sni=\(proxyFieldEncode(sni))") }
            if let pinSHA256, !pinSHA256.isEmpty { parts.append("pin=\(proxyFieldEncode(pinSHA256))") }
            if let obfs, !obfs.isEmpty {
                parts.append("obfs=\(proxyFieldEncode(obfs))")
                let opw = (obfsPassword ?? "").isEmpty ? "%00" : proxyFieldEncode(obfsPassword!)
                parts.append("obfs_password=\(opw)")
            }
            if let ech, !ech.isEmpty { parts.append("ech=\(proxyFieldEncode(ech))") }
            if let upMbps { parts.append("upmbps=\(upMbps)") }
            if let downMbps { parts.append("downmbps=\(downMbps)") }
            if let hopSeconds { parts.append("hop=\(hopSeconds)") }
            return parts.joined(separator: " ")
        }
        let host = Self.validHost(host) ? host : "invalid"
        let port = Self.validPort(port) ? port : 0
        var line = "\(kind.rawValue) \(host) \(port)"
        if let user = username, !user.isEmpty {
            let password = password ?? ""
            line += " \(proxyFieldEncode(user)) \(password.isEmpty ? "%00" : proxyFieldEncode(password))"
        }
        return line
    }
}

extension AppSettings {
    var proxiesOn: Bool { proxiesPaused != true }

    /// The proxies the background service gets, in order: proxy n in its
    /// status is the n-th of these.
    var activeProxyRoutes: [ProxyRoute] {
        guard proxiesOn else { return [] }
        return (proxyRoutes ?? []).filter { $0.enabled && !$0.sites.isEmpty }
    }

    /// The proxies' own servers never go through Cisco (DESIGN §69.21,
    /// user: 「那我建议所有代理地址都默认直连，不要走公司」「不要走cisco」;
    /// for Hysteria2 there is no other way, §70.6: QUIC's first packet does
    /// not fit the tunnel). Exact DNS names identify proxy servers to the
    /// forwarder, and IPv4 addresses become /32 networks. A proxy on this
    /// Mac (loopback) needs neither.
    private var proxyServers: [String] {
        var seen = Set<String>()
        return activeProxyRoutes.map { $0.host.lowercased() }
            .filter { host in
                ProxyRoute.validHost(host) && !host.contains(":") && host != "localhost" && !host.hasPrefix("127.")
                    && seen.insert(host).inserted
            }
    }
    var proxyServerDirectRules: [String] {
        proxyServers.filter { !isValidIPv4Address($0) }.map { "full:\($0)" }
    }
    var proxyServerDNSLines: [String] {
        proxyServerDirectRules.map { "directserver:" + $0.dropFirst("full:".count) }
    }
    var proxyServerDirectNetworks: [String] {
        proxyServers.filter(isValidIPv4Address).map { "\($0)/32" }
    }

    /// What the service gets when the split list is off: the proxy
    /// servers' own way around Cisco, then the proxies.
    var proxyRuleText: String {
        // The full: entries keep the local DNS split on older services.
        (proxyServerDirectRules + proxyServerDNSLines + proxyLines).joined(separator: "\n")
    }

    /// The proxies as the background service reads them, inside the split
    /// list: "proxy:<n> <kind> ...", then "via:<n>:<rule>" per expanded rule
    /// (geoip as "ipcidr:") and "vianet:<n>:<cidr>" per written network, in
    /// the user's order. An older service ignores unknown lines or types and
    /// refuses connections to unknown proxies (fail closed).
    var proxyLines: [String] {
        var out: [String] = []
        for (index, route) in activeProxyRoutes.enumerated() {
            let line = route.serverLine(password: ProxyPasswords.password(for: route),
                                        obfsPassword: ProxyPasswords.obfsPassword(for: route))
            out.append("proxy:\(index) " + line)
            out.append("proxyhealth:\(index) " + route.healthKey.uuidString)
            if let dns = route.dns?.wire { out.append("proxydns:\(index) " + dns) }
            let rules = route.sites.compactMap(ListRule.parse)
            for rule in rules {
                if case .network(let cidr) = rule { out.append("vianet:\(index):\(cidr)") }
            }
            // The same expansion as the split list (Rust core, §66.30).
            let named = rules.filter { !$0.isNetwork }.map(\.text)
            for item in GeoData.expand(named, networks: false).split(separator: "\n") where !item.isEmpty {
                out.append("via:\(index):\(item)")
            }
            for item in GeoData.expand(route.exceptions ?? [], networks: true).split(separator: "\n") {
                out.append("via:\(index):except:\(item)")
            }
        }
        return out
    }
}

/// A proxy written as one line, the way proxies are usually shared:
/// `socks5://user:pass@1.2.3.4:1080`, `socks5h://…`, `http://host:8080`,
/// `hysteria2://…` / `hy2://…`, `user:pass@host:port` or `host:port` (SOCKS5),
/// `[::1]:1080`, and the Surge / Clash style `socks5, host, port[, user, pass]`.
struct ProxyLink: Equatable, Decodable {
    var kind: ProxyRoute.Kind
    var host: String
    var port: Int
    var username: String?
    var password: String?
    var name: String?
    /// The type was not written: SOCKS5 was assumed (shown to the user).
    var assumedKind = false
    /// Hysteria2 fields (parsed by the Rust core).
    var ports: String? = nil
    var sni: String? = nil
    var pinSHA256: String? = nil
    var obfs: String? = nil
    var obfsPassword: String? = nil
    var ech: String? = nil
    var upMbps: Int? = nil
    var downMbps: Int? = nil
    var hopSeconds: Int? = nil
    var hysteriaSummary: String? = nil

    enum Parsed: Equatable {
        case link(ProxyLink)
        case problem(String)
        var link: ProxyLink? { if case .link(let value) = self { return value } else { return nil } }
        var problem: String? { if case .problem(let value) = self { return value } else { return nil } }
    }

    var summary: String {
        if kind == .hysteria2, let hysteriaSummary { return hysteriaSummary }
        let address = host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"
        var text = "\(kind.label)\(assumedKind ? "（未写类型，按 SOCKS5）" : "") · \(address)"
        if let username { text += " · 用户 \(username)\(password == nil ? "" : "，带密码")" }
        return text
    }

    /// The line to show when editing: never the password or obfs-password.
    static func display(_ route: ProxyRoute) -> String {
        if route.kind == .hysteria2 {
            var params: [String] = []
            if let sni = route.sni, !sni.isEmpty { params.append("sni=\(proxyFieldEncode(sni))") }
            if let pin = route.pinSHA256, !pin.isEmpty { params.append("pinSHA256=\(proxyFieldEncode(pin))") }
            if let obfs = route.obfs, !obfs.isEmpty { params.append("obfs=\(proxyFieldEncode(obfs))") }
            if let ech = route.ech, !ech.isEmpty { params.append("ech=\(proxyFieldEncode(ech))") }
            if let u = route.upMbps { params.append("upmbps=\(u)") }
            if let d = route.downMbps { params.append("downmbps=\(d)") }
            if let h = route.hopSeconds { params.append("hop=\(h)") }
            let query = params.isEmpty ? "" : "/?" + params.joined(separator: "&")
            return "hysteria2://\(route.host):\(route.effectivePorts)\(query)"
        }
        let host = route.host.contains(":") ? "[\(route.host)]" : route.host
        let user = (route.username ?? "").isEmpty ? "" : proxyFieldEncode(route.username!) + "@"
        return "\(route.kind.rawValue)://\(user)\(host):\(route.port)"
    }

    /// Whether a proxy server still goes through Cisco under `settings`:
    /// not yet among the saved proxies' servers, the direct list or the
    /// local networks (the editor saves before checking such one, §69.21).
    static func serverStillThroughCisco(host: String, settings: AppSettings) -> Bool {
        if settings.proxyServerDirectRules.contains("full:\(host.lowercased())") { return false }
        let isIP = isValidIPv4Address(host)
        if DirectSites.covering(DirectSites.sites(settings), host: isIP ? nil : host, address: isIP ? host : "") != nil {
            return false
        }
        if isIP {
            // Check private/loopback ranges and configured allow networks (LAN).
            let lanAndPrivate = settings.effectiveAllowNetworks + ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
            let asDirect = lanAndPrivate.map { DirectSite(name: $0, domains: [$0]) }
            if DirectSites.covering(asDirect, host: nil, address: host) != nil {
                return false
            }
        }
        return true
    }

    static func parse(_ input: String) -> Parsed {
        struct Response: Decodable {
            let link: ProxyLink?
            let error: String?
        }
        let raw = input.utf8CString.withUnsafeBufferPointer { bytes in
            ac_proxy_link_parse(bytes.baseAddress!, bytes.count - 1)
        }
        guard let raw else { return .problem("无法解析代理链接") }
        defer { proxy_routes_string_free(raw) }
        guard let response = try? JSONDecoder().decode(Response.self, from: Data(String(cString: raw).utf8)) else {
            return .problem("无法解析代理链接")
        }
        if let link = response.link { return .link(link) }
        return .problem(response.error ?? "无法解析代理链接")
    }
}
