import Foundation

@_silgen_name("ac_proxy_link_parse")
private func ac_proxy_link_parse(_ bytes: UnsafePointer<CChar>, _ count: Int) -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_string_free")
private func proxy_routes_string_free(_ s: UnsafeMutablePointer<CChar>?)

/// A proxy and the sites that go through it (DESIGN.md §六十九, §七十,
/// spec/sing-box-proxy.md). SOCKS5 and HTTP run natively in Rust; the seven
/// managed protocols (Trojan, Hysteria2, VLESS-Reality, AnyTLS, SS2022, TUIC,
/// VMess-WS) share one minimal sing-box engine process managed by Rust.
struct ProxyRoute: Codable, Equatable, Identifiable {
    enum Kind: String, Codable, CaseIterable, Identifiable {
        case socks5, http, hysteria2, trojan, vless, anytls, ss2022, tuic, vmess
        var id: String { rawValue }
        var label: String {
            switch self {
            case .socks5: return "SOCKS5"
            case .http: return "HTTP"
            case .hysteria2: return "Hysteria2"
            case .trojan: return "Trojan"
            case .vless: return "VLESS-Reality"
            case .anytls: return "AnyTLS"
            case .ss2022: return "SS2022"
            case .tuic: return "TUIC"
            case .vmess: return "VMess-WS"
            }
        }
        /// Runs through the shared minimal sing-box engine (not native Rust).
        var isManaged: Bool { self != .socks5 && self != .http }
        /// Protocols added with the unified sing-box engine; encoded in
        /// versioned keys so older Apps fail closed instead of dialing SOCKS5.
        var isVersionedManaged: Bool {
            switch self {
            case .vless, .anytls, .ss2022, .tuic, .vmess: return true
            case .socks5, .http, .hysteria2, .trojan: return false
            }
        }
        /// Credential is a single password/key without username or UUID.
        var passwordOnly: Bool {
            switch self {
            case .hysteria2, .trojan, .anytls, .ss2022: return true
            default: return false
            }
        }
        var usesUUID: Bool {
            self == .vless || self == .tuic || self == .vmess
        }
        var usesPassword: Bool {
            switch self {
            case .socks5, .http, .hysteria2, .trojan, .anytls, .ss2022, .tuic: return true
            case .vless, .vmess: return false
            }
        }
        /// TCP-based protocols can reach the proxy server through the own-connection
        /// Cisco VPN tunnel when the local network cannot. QUIC/UDP protocols
        /// (Hysteria2, TUIC) exceed the VPN tunnel MTU (1230 B, DESIGN §70.6).
        var supportsViaCisco: Bool {
            self != .hysteria2 && self != .tuic
        }
        /// True when traffic to the proxy server is unencrypted so the company
        /// network would see destination hostnames if routed via Cisco.
        func isPlaintextOverTunnel(vmessTLS: Bool?) -> Bool {
            self == .socks5 || self == .http || (self == .vmess && vmessTLS != true)
        }
    }

    var id = UUID()
    var healthRevision: UUID?
    var healthKey: UUID { healthRevision ?? id }
    var name: String
    var kind: Kind
    /// Preserved raw kind when decoded from a newer App whose protocol this
    /// build does not recognize; fails closed without losing the user's rules.
    var unsupportedKind: String? = nil
    var host: String
    var port: Int
    var sites: [String]
    var exceptions: [String]? = nil
    var dns: DNSOverride? = nil
    var enabled: Bool = true
    /// Username for SOCKS5/HTTP; secrets live in the keychain.
    var username: String?
    /// Changes whenever the password (or PSK / auth) is saved in the keychain.
    var passwordStamp: String?
    /// Hysteria2 port specification (e.g. "443", "443,5000-6000", "20000-50000").
    var hysteriaPorts: String?
    var sni: String?
    var pinSHA256: String?
    var obfs: String?
    /// Changes whenever the Hysteria2 obfs-password is saved in the keychain.
    var obfsPasswordStamp: String?
    var ech: String?
    var upMbps: Int?
    var downMbps: Int?
    var hopSeconds: Int?
    /// Changes whenever the UUID (VLESS, TUIC, VMess) is saved in the keychain.
    var uuidStamp: String? = nil
    /// VLESS-Reality public key (`pbk`).
    var publicKey: String? = nil
    /// VLESS-Reality short ID (`sid`).
    var shortID: String? = nil
    /// VLESS-Reality uTLS fingerprint (`fp`).
    var fingerprint: String? = nil
    /// VLESS flow (e.g. `xtls-rprx-vision`).
    var flow: String? = nil
    /// Shadowsocks 2022 cipher method.
    var method: String? = nil
    /// TUIC ALPN list.
    var alpn: [String]? = nil
    /// TUIC congestion control (`bbr`, `cubic`, `new_reno`).
    var congestionControl: String? = nil
    /// TUIC UDP relay mode (`native`, `quic`).
    var udpRelayMode: String? = nil
    /// VMess cipher (`auto`, `aes-128-gcm`, `chacha20-poly1305`, `zero`, `none`).
    var vmessSecurity: String? = nil
    /// VMess WebSocket Host header.
    var wsHost: String? = nil
    /// VMess WebSocket path when free of `?` query tokens (tokenized paths go
    /// to the keychain under `wsPathStamp`).
    var wsPath: String? = nil
    /// Changes whenever a tokenized VMess WebSocket path is saved in the keychain.
    var wsPathStamp: String? = nil
    /// VMess over TLS (WSS) when true; plaintext WS when false/nil.
    var vmessTLS: Bool? = nil
    /// Another proxy that takes this one's sites while it cannot be reached
    /// (spec/trojan-proxy.md §4.2). Never direct, never Cisco.
    var fallbackID: UUID?
    /// TCP-based proxies: when the local network cannot reach the server, reach it
    /// through the own connection's tunnel. Off unless turned on.
    var viaCisco: Bool?

    var effectivePorts: String {
        if let p = hysteriaPorts, !p.isEmpty { return p }
        return port > 0 ? "\(port)" : "443"
    }

    var address: String {
        if kind == .hysteria2 { return "\(host):\(effectivePorts)" }
        return host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"
    }
    var rowSubtitle: String {
        if let raw = unsupportedKind { return "不支持的代理类型（\(raw)）· 请更新 App" }
        if host.isEmpty { return "\(kind.label) · 还没填链接（导入的代理）" }
        let ciscoSuffix = (kind.supportsViaCisco && viaCisco == true) ? " · 直连不通时经 Cisco" : ""
        switch kind {
        case .hysteria2:
            return "Hysteria2 · \(host):\(effectivePorts)"
        case .trojan:
            return "Trojan · \(address)\(ciscoSuffix)"
        case .vless:
            return "VLESS-Reality · \(address)\(ciscoSuffix)"
        case .anytls:
            return "AnyTLS · \(address)\(ciscoSuffix)"
        case .ss2022:
            let cipher = (method ?? "").isEmpty ? "" : " · \(method!)"
            return "SS2022 · \(address)\(cipher)\(ciscoSuffix)"
        case .tuic:
            return "TUIC · \(address)"
        case .vmess:
            let scy = (vmessSecurity ?? "auto").lowercased()
            let proto: String
            if vmessTLS == true {
                proto = "VMess-WSS"
            } else if scy == "none" || scy == "zero" {
                proto = "VMess-WS（明文无加密）"
            } else {
                proto = "VMess-WS（无外层 TLS）"
            }
            return "\(proto) · \(address)\(ciscoSuffix)"
        case .socks5, .http:
            return ProxyLink.display(self).replacingOccurrences(of: "://", with: " · ") + ciscoSuffix
        }
    }
    var summary: String {
        if let raw = unsupportedKind { return "不支持的类型 \(raw) · \(sites.count) 条规则" }
        let login = (username ?? "").isEmpty ? "" : " · 用户 \(username!)"
        return "\(kind.label) · \(address)\(login) · \(sites.count) 条规则"
    }
    /// The keychain service account prefix for this proxy's secrets.
    var keychainServer: String { "proxy-\(id.uuidString)" }

    static func validHost(_ host: String) -> Bool {
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_:")
        return !host.isEmpty && host.count <= 253 && host.unicodeScalars.allSatisfy(allowed.contains)
    }

    static func validPort(_ port: Int) -> Bool { (1...65535).contains(port) }

    init(id: UUID = UUID(), name: String, kind: Kind, host: String, port: Int, sites: [String], enabled: Bool = true,
         username: String? = nil, passwordStamp: String? = nil, hysteriaPorts: String? = nil, sni: String? = nil,
         pinSHA256: String? = nil, obfs: String? = nil, obfsPasswordStamp: String? = nil, ech: String? = nil,
         upMbps: Int? = nil, downMbps: Int? = nil, hopSeconds: Int? = nil,
         uuidStamp: String? = nil, publicKey: String? = nil, shortID: String? = nil, fingerprint: String? = nil,
         flow: String? = nil, method: String? = nil, alpn: [String]? = nil, congestionControl: String? = nil,
         udpRelayMode: String? = nil, vmessSecurity: String? = nil, wsHost: String? = nil, wsPath: String? = nil,
         wsPathStamp: String? = nil, vmessTLS: Bool? = nil, unsupportedKind: String? = nil) {
        self.id = id; self.name = name; self.kind = kind; self.unsupportedKind = unsupportedKind
        self.host = host; self.port = port; self.sites = sites; self.enabled = enabled
        self.username = username; self.passwordStamp = passwordStamp
        self.hysteriaPorts = hysteriaPorts; self.sni = sni; self.pinSHA256 = pinSHA256
        self.obfs = obfs; self.obfsPasswordStamp = obfsPasswordStamp; self.ech = ech
        self.upMbps = upMbps; self.downMbps = downMbps; self.hopSeconds = hopSeconds
        self.uuidStamp = uuidStamp; self.publicKey = publicKey; self.shortID = shortID
        self.fingerprint = fingerprint; self.flow = flow; self.method = method
        self.alpn = alpn; self.congestionControl = congestionControl; self.udpRelayMode = udpRelayMode
        self.vmessSecurity = vmessSecurity; self.wsHost = wsHost; self.wsPath = wsPath
        self.wsPathStamp = wsPathStamp; self.vmessTLS = vmessTLS
    }

    private enum CodingKeys: String, CodingKey {
        case id, healthRevision, name, kind, host, port, sites, exceptions, dns, enabled
        case username, passwordStamp, hysteriaPorts, sni, pinSHA256, obfs, obfsPasswordStamp
        case ech, upMbps, downMbps, hopSeconds, fallbackID, viaCisco
        // Versioned keys for the five new managed protocols (spec/sing-box-proxy.md §4):
        // an older App (0.7.21) sees legacy host="" port=0 and fails closed instead of
        // sending a plaintext SOCKS5 handshake to the real server.
        case managedKind, managedHost, managedPort, managedPasswordStamp
        case unsupportedKind, uuidStamp, publicKey, shortID, fingerprint, flow
        case method, alpn, congestionControl, udpRelayMode
        case vmessSecurity, wsHost, wsPath, wsPathStamp, vmessTLS
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(UUID.self, forKey: .id) ?? UUID()
        healthRevision = try c.decodeIfPresent(UUID.self, forKey: .healthRevision)
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        sites = try c.decodeIfPresent([String].self, forKey: .sites) ?? []
        exceptions = try c.decodeIfPresent([String].self, forKey: .exceptions)
        dns = try c.decodeIfPresent(DNSOverride.self, forKey: .dns)
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? true
        username = try c.decodeIfPresent(String.self, forKey: .username)
        hysteriaPorts = try c.decodeIfPresent(String.self, forKey: .hysteriaPorts)
        sni = try c.decodeIfPresent(String.self, forKey: .sni)
        pinSHA256 = try c.decodeIfPresent(String.self, forKey: .pinSHA256)
        obfs = try c.decodeIfPresent(String.self, forKey: .obfs)
        obfsPasswordStamp = try c.decodeIfPresent(String.self, forKey: .obfsPasswordStamp)
        ech = try c.decodeIfPresent(String.self, forKey: .ech)
        upMbps = try c.decodeIfPresent(Int.self, forKey: .upMbps)
        downMbps = try c.decodeIfPresent(Int.self, forKey: .downMbps)
        hopSeconds = try c.decodeIfPresent(Int.self, forKey: .hopSeconds)
        uuidStamp = try c.decodeIfPresent(String.self, forKey: .uuidStamp)
        publicKey = try c.decodeIfPresent(String.self, forKey: .publicKey)
        shortID = try c.decodeIfPresent(String.self, forKey: .shortID)
        fingerprint = try c.decodeIfPresent(String.self, forKey: .fingerprint)
        flow = try c.decodeIfPresent(String.self, forKey: .flow)
        method = try c.decodeIfPresent(String.self, forKey: .method)
        alpn = try c.decodeIfPresent([String].self, forKey: .alpn)
        congestionControl = try c.decodeIfPresent(String.self, forKey: .congestionControl)
        udpRelayMode = try c.decodeIfPresent(String.self, forKey: .udpRelayMode)
        vmessSecurity = try c.decodeIfPresent(String.self, forKey: .vmessSecurity)
        wsHost = try c.decodeIfPresent(String.self, forKey: .wsHost)
        wsPath = try c.decodeIfPresent(String.self, forKey: .wsPath)
        wsPathStamp = try c.decodeIfPresent(String.self, forKey: .wsPathStamp)
        vmessTLS = try c.decodeIfPresent(Bool.self, forKey: .vmessTLS)
        fallbackID = try c.decodeIfPresent(UUID.self, forKey: .fallbackID)
        viaCisco = try c.decodeIfPresent(Bool.self, forKey: .viaCisco)

        if let rawManaged = try c.decodeIfPresent(String.self, forKey: .managedKind), !rawManaged.isEmpty {
            if let parsed = Kind(rawValue: rawManaged) {
                kind = parsed
                unsupportedKind = nil
            } else {
                kind = .socks5
                unsupportedKind = rawManaged
            }
            host = try c.decodeIfPresent(String.self, forKey: .managedHost) ?? ""
            port = try c.decodeIfPresent(Int.self, forKey: .managedPort) ?? 0
            passwordStamp = try c.decodeIfPresent(String.self, forKey: .managedPasswordStamp)
        } else if let rawKind = try c.decodeIfPresent(String.self, forKey: .kind), !rawKind.isEmpty {
            if let parsed = Kind(rawValue: rawKind) {
                kind = parsed
                unsupportedKind = try c.decodeIfPresent(String.self, forKey: .unsupportedKind)
                host = try c.decodeIfPresent(String.self, forKey: .host) ?? ""
                port = try c.decodeIfPresent(Int.self, forKey: .port) ?? 0
                passwordStamp = try c.decodeIfPresent(String.self, forKey: .passwordStamp)
            } else {
                // Unknown future kind: keep rules & fail closed, never dial as SOCKS5.
                kind = .socks5
                unsupportedKind = rawKind
                host = ""
                port = 0
                passwordStamp = nil
            }
        } else {
            // Very old settings predating `kind` field: legacy SOCKS5.
            kind = .socks5
            unsupportedKind = nil
            host = try c.decodeIfPresent(String.self, forKey: .host) ?? ""
            port = try c.decodeIfPresent(Int.self, forKey: .port) ?? 0
            passwordStamp = try c.decodeIfPresent(String.self, forKey: .passwordStamp)
        }
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(id, forKey: .id)
        try c.encodeIfPresent(healthRevision, forKey: .healthRevision)
        try c.encode(name, forKey: .name)
        try c.encode(sites, forKey: .sites)
        try c.encodeIfPresent(exceptions, forKey: .exceptions)
        try c.encodeIfPresent(dns, forKey: .dns)
        try c.encode(enabled, forKey: .enabled)
        try c.encodeIfPresent(fallbackID, forKey: .fallbackID)
        try c.encodeIfPresent(viaCisco, forKey: .viaCisco)

        if let raw = unsupportedKind {
            try c.encode("unsupported", forKey: .kind)
            try c.encode("", forKey: .host)
            try c.encode(0, forKey: .port)
            try c.encode(raw, forKey: .managedKind)
            try c.encode(host, forKey: .managedHost)
            try c.encode(port, forKey: .managedPort)
            try c.encodeIfPresent(passwordStamp, forKey: .managedPasswordStamp)
        } else if kind.isVersionedManaged {
            // Keep legacy fields inert so downgrading to 0.7.21 cannot dial the
            // real server via SOCKS5 (spec/sing-box-proxy.md §4).
            try c.encode("unsupported", forKey: .kind)
            try c.encode("", forKey: .host)
            try c.encode(0, forKey: .port)
            try c.encode(kind.rawValue, forKey: .managedKind)
            try c.encode(host, forKey: .managedHost)
            try c.encode(port, forKey: .managedPort)
            try c.encodeIfPresent(passwordStamp, forKey: .managedPasswordStamp)
        } else {
            try c.encode(kind, forKey: .kind)
            try c.encode(host, forKey: .host)
            try c.encode(port, forKey: .port)
            try c.encodeIfPresent(username, forKey: .username)
            try c.encodeIfPresent(passwordStamp, forKey: .passwordStamp)
        }

        try c.encodeIfPresent(hysteriaPorts, forKey: .hysteriaPorts)
        try c.encodeIfPresent(sni, forKey: .sni)
        try c.encodeIfPresent(pinSHA256, forKey: .pinSHA256)
        try c.encodeIfPresent(obfs, forKey: .obfs)
        try c.encodeIfPresent(obfsPasswordStamp, forKey: .obfsPasswordStamp)
        try c.encodeIfPresent(ech, forKey: .ech)
        try c.encodeIfPresent(upMbps, forKey: .upMbps)
        try c.encodeIfPresent(downMbps, forKey: .downMbps)
        try c.encodeIfPresent(hopSeconds, forKey: .hopSeconds)
        try c.encodeIfPresent(uuidStamp, forKey: .uuidStamp)
        try c.encodeIfPresent(publicKey, forKey: .publicKey)
        try c.encodeIfPresent(shortID, forKey: .shortID)
        try c.encodeIfPresent(fingerprint, forKey: .fingerprint)
        try c.encodeIfPresent(flow, forKey: .flow)
        try c.encodeIfPresent(method, forKey: .method)
        try c.encodeIfPresent(alpn, forKey: .alpn)
        try c.encodeIfPresent(congestionControl, forKey: .congestionControl)
        try c.encodeIfPresent(udpRelayMode, forKey: .udpRelayMode)
        try c.encodeIfPresent(vmessSecurity, forKey: .vmessSecurity)
        try c.encodeIfPresent(wsHost, forKey: .wsHost)
        try c.encodeIfPresent(wsPath, forKey: .wsPath)
        try c.encodeIfPresent(wsPathStamp, forKey: .wsPathStamp)
        try c.encodeIfPresent(vmessTLS, forKey: .vmessTLS)
    }
}

/// Proxy secrets, read from the keychain at most once per run per saved
/// credential (each stamp changes on every save). Isolated per node and
/// secret role (`proxy`, `proxy-obfs`, `proxy-uuid`, `proxy-wspath`).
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
    static var readUUID: (ProxyRoute) -> String? = { route in
        KeychainStore.read(server: route.keychainServer, username: "proxy-uuid")
    }
    static var readWsPath: (ProxyRoute) -> String? = { route in
        KeychainStore.read(server: route.keychainServer, username: "proxy-wspath")
    }

    static func password(for route: ProxyRoute) -> String? {
        guard route.unsupportedKind == nil, route.kind.usesPassword, let stamp = route.passwordStamp else { return nil }
        if !route.kind.isManaged, (route.username ?? "").isEmpty { return nil }
        let key = "\(route.id.uuidString)|\(stamp)"
        lock.lock(); defer { lock.unlock() }
        if let known = cache[key] { return known }
        guard let value = read(route), !value.isEmpty else { return nil }
        cache[key] = value
        return value
    }

    static func obfsPassword(for route: ProxyRoute) -> String? {
        guard route.unsupportedKind == nil, route.kind == .hysteria2, let stamp = route.obfsPasswordStamp, !(route.obfs ?? "").isEmpty else { return nil }
        let key = "\(route.id.uuidString)|obfs|\(stamp)"
        lock.lock(); defer { lock.unlock() }
        if let known = cache[key] { return known }
        guard let value = readObfs(route), !value.isEmpty else { return nil }
        cache[key] = value
        return value
    }

    static func uuid(for route: ProxyRoute) -> String? {
        guard route.unsupportedKind == nil, route.kind.usesUUID, let stamp = route.uuidStamp else { return nil }
        let key = "\(route.id.uuidString)|uuid|\(stamp)"
        lock.lock(); defer { lock.unlock() }
        if let known = cache[key] { return known }
        guard let value = readUUID(route), !value.isEmpty else { return nil }
        cache[key] = value
        return value
    }

    static func clearCache() {
        lock.lock(); defer { lock.unlock() }
        cache.removeAll()
    }

    static func wsPath(for route: ProxyRoute) -> String? {
        guard route.unsupportedKind == nil, route.kind == .vmess else { return nil }
        if let stamp = route.wsPathStamp {
            let key = "\(route.id.uuidString)|wspath|\(stamp)"
            lock.lock(); defer { lock.unlock() }
            if let known = cache[key] { return known }
            // A secret WS path (wsPathStamp != nil) must fail closed when
            // Keychain cannot supply it — never fall back to route.wsPath or "/".
            guard let value = readWsPath(route), !value.isEmpty else { return nil }
            cache[key] = value
            return value
        }
        return route.wsPath
    }

    static func save(_ password: String, for route: ProxyRoute) -> Bool {
        KeychainStore.save(server: route.keychainServer, username: "proxy", password: password)
    }

    static func saveObfs(_ password: String, for route: ProxyRoute) -> Bool {
        KeychainStore.save(server: route.keychainServer, username: "proxy-obfs", password: password)
    }

    static func saveUUID(_ uuid: String, for route: ProxyRoute) -> Bool {
        KeychainStore.save(server: route.keychainServer, username: "proxy-uuid", password: uuid)
    }

    static func saveWsPath(_ path: String, for route: ProxyRoute) -> Bool {
        KeychainStore.save(server: route.keychainServer, username: "proxy-wspath", password: path)
    }

    static func deleteObfs(for route: ProxyRoute) {
        _ = KeychainStore.delete(server: route.keychainServer, username: "proxy-obfs")
    }

    static func deleteUUID(for route: ProxyRoute) {
        _ = KeychainStore.delete(server: route.keychainServer, username: "proxy-uuid")
    }

    static func deleteWsPath(for route: ProxyRoute) {
        _ = KeychainStore.delete(server: route.keychainServer, username: "proxy-wspath")
    }

    static func deletePassword(for route: ProxyRoute) {
        _ = KeychainStore.delete(server: route.keychainServer, username: "proxy")
    }

    static func delete(for route: ProxyRoute) {
        delete(for: [route])
    }

    static func delete(for routes: [ProxyRoute]) {
        guard !routes.isEmpty else { return }
        var changes: [String: String?] = [:]
        for route in routes {
            for role in ["proxy", "proxy-obfs", "proxy-uuid", "proxy-wspath"] {
                changes[KeychainStore.name(server: route.keychainServer, username: role)] = .some(nil)
            }
        }
        _ = SecretVault.commit(changes)
        for route in routes {
            for role in ["proxy", "proxy-obfs", "proxy-uuid", "proxy-wspath"] {
                KeychainStore.deleteLegacy(server: route.keychainServer, username: role)
            }
        }
    }

    /// Commits all credential writes and unused-slot pruning for one edited route
    /// in a single atomic SecretVault write (spec/sing-box-proxy.md §4).
    /// Returns false without mutating `saved` or the vault if the write fails.
    static func commitSecrets(for saved: inout ProxyRoute, link l: ProxyLink,
                              keepsPassword: Bool, keepsObfsPassword: Bool,
                              keepsUUID: Bool, keepsWsPath: Bool) -> Bool {
        var next = saved
        var changes: [String: String?] = [:]
        var removedRoles: [String] = []
        let server = next.keychainServer

        func put(_ role: String, _ value: String) {
            changes[KeychainStore.name(server: server, username: role)] = .some(value)
        }
        func remove(_ role: String) {
            changes[KeychainStore.name(server: server, username: role)] = .some(nil)
            removedRoles.append(role)
        }

        if l.kind.usesPassword {
            if !l.kind.isManaged && l.username == nil {
                remove("proxy")
                next.passwordStamp = nil
            } else if let password = l.password {
                put("proxy", password)
                next.passwordStamp = UUID().uuidString
            } else if !keepsPassword {
                remove("proxy")
                next.passwordStamp = nil
            }
        } else {
            remove("proxy")
            next.passwordStamp = nil
        }

        if l.kind == .hysteria2 {
            if l.obfs == nil {
                remove("proxy-obfs")
                next.obfsPasswordStamp = nil
            } else if let obfsPassword = l.obfsPassword {
                put("proxy-obfs", obfsPassword)
                next.obfsPasswordStamp = UUID().uuidString
            } else if !keepsObfsPassword {
                remove("proxy-obfs")
                next.obfsPasswordStamp = nil
            }
        } else {
            remove("proxy-obfs")
            next.obfsPasswordStamp = nil
        }

        if l.kind.usesUUID {
            if let uuid = l.uuid {
                put("proxy-uuid", uuid)
                next.uuidStamp = UUID().uuidString
            } else if !keepsUUID {
                remove("proxy-uuid")
                next.uuidStamp = nil
            }
        } else {
            remove("proxy-uuid")
            next.uuidStamp = nil
        }

        if l.kind == .vmess {
            if let path = l.wsPath, path.contains("?") {
                next.wsPath = nil
                put("proxy-wspath", path)
                next.wsPathStamp = UUID().uuidString
            } else if l.wsPath != nil {
                remove("proxy-wspath")
                next.wsPathStamp = nil
            } else if !keepsWsPath {
                remove("proxy-wspath")
                next.wsPathStamp = nil
            }
        } else {
            remove("proxy-wspath")
            next.wsPathStamp = nil
        }

        guard SecretVault.commit(changes) else { return false }
        for role in removedRoles {
            KeychainStore.deleteLegacy(server: server, username: role)
        }
        saved = next
        return true
    }

    /// Commits all credentials for a batch of newly imported proxy routes in ONE
    /// atomic SecretVault write. On failure, no secrets or route stamps change.
    static func commitImportBatch(_ items: inout [(route: ProxyRoute, link: ProxyLink?)]) -> Bool {
        var nextItems = items
        var changes: [String: String?] = [:]
        for i in nextItems.indices {
            guard let l = nextItems[i].link else { continue }
            var route = nextItems[i].route
            let server = route.keychainServer
            if let obfsPassword = l.obfsPassword, l.kind == .hysteria2, l.obfs != nil {
                changes[KeychainStore.name(server: server, username: "proxy-obfs")] = .some(obfsPassword)
                route.obfsPasswordStamp = UUID().uuidString
            }
            if let password = l.password, l.kind.usesPassword, (l.kind.isManaged || l.username != nil) {
                changes[KeychainStore.name(server: server, username: "proxy")] = .some(password)
                route.passwordStamp = UUID().uuidString
            }
            if let uuid = l.uuid, l.kind.usesUUID {
                changes[KeychainStore.name(server: server, username: "proxy-uuid")] = .some(uuid)
                route.uuidStamp = UUID().uuidString
            }
            if l.kind == .vmess, let path = l.wsPath, path.contains("?") {
                route.wsPath = nil
                changes[KeychainStore.name(server: server, username: "proxy-wspath")] = .some(path)
                route.wsPathStamp = UUID().uuidString
            }
            nextItems[i].route = route
        }
        guard SecretVault.commit(changes) else { return false }
        items = nextItems
        return true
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
    /// Clears every protocol-specific non-secret field that does not belong to `kind`.
    mutating func applyProtocolFields(from l: ProxyLink) {
        kind = l.kind
        unsupportedKind = nil
        host = l.host
        port = l.port
        username = l.kind.isManaged ? nil : l.username
        hysteriaPorts = nil; sni = nil; pinSHA256 = nil; obfs = nil; ech = nil
        upMbps = nil; downMbps = nil; hopSeconds = nil
        publicKey = nil; shortID = nil; fingerprint = nil; flow = nil
        method = nil; alpn = nil; congestionControl = nil; udpRelayMode = nil
        vmessSecurity = nil; wsHost = nil; wsPath = nil; vmessTLS = nil
        switch l.kind {
        case .socks5, .http:
            break
        case .hysteria2:
            hysteriaPorts = l.ports
            sni = l.sni
            pinSHA256 = l.pinSHA256
            obfs = l.obfs
            ech = l.ech
            upMbps = l.upMbps
            downMbps = l.downMbps
            hopSeconds = l.hopSeconds
        case .trojan, .anytls:
            sni = l.sni
            pinSHA256 = l.pinSHA256
        case .vless:
            sni = l.sni
            publicKey = l.publicKey
            shortID = l.shortID
            fingerprint = l.fingerprint
            flow = l.flow
        case .ss2022:
            method = l.method
        case .tuic:
            sni = l.sni
            pinSHA256 = l.pinSHA256
            alpn = l.alpn
            congestionControl = l.congestionControl
            udpRelayMode = l.udpRelayMode
        case .vmess:
            vmessSecurity = l.security
            wsHost = l.wsHost
            if let p = l.wsPath, !p.contains("?") {
                wsPath = p
            }
            vmessTLS = l.tls
            sni = l.tls == true ? l.sni : nil
            pinSHA256 = l.tls == true ? l.pinSHA256 : nil
        }
    }

    /// Encodes one rule line as the Rust core parses it (`ManagedSpec::parse_rule_line`
    /// or native `socks5` / `http`). An invalid or unsupported route still declares
    /// the slot (`socks5 invalid 0`) so its sites fail closed and never leak.
    func serverLine(password: String?, obfsPassword: String? = nil, uuid: String? = nil, wsPath resolvedWsPath: String? = nil) -> String {
        if unsupportedKind != nil { return "socks5 invalid 0" }
        let safeHost = Self.validHost(host) && !host.contains(":") ? proxyFieldEncode(host) : "invalid"
        let safePort = Self.validPort(port) ? port : 0
        switch kind {
        case .hysteria2:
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
        case .trojan:
            let auth = (password ?? "").isEmpty ? "%00" : proxyFieldEncode(password!)
            var parts = ["trojan", safeHost, "\(safePort)", "auth=\(auth)"]
            if let sni, !sni.isEmpty { parts.append("sni=\(proxyFieldEncode(sni))") }
            if let pinSHA256, !pinSHA256.isEmpty { parts.append("pin=\(proxyFieldEncode(pinSHA256))") }
            if viaCisco == true { parts.append("cisco=1") }
            return parts.joined(separator: " ")
        case .vless:
            let uid = (uuid ?? "").isEmpty ? "%00" : proxyFieldEncode(uuid!)
            let pbk = (publicKey ?? "").isEmpty ? "%00" : proxyFieldEncode(publicKey!)
            let sniVal = (sni ?? "").isEmpty ? "%00" : proxyFieldEncode(sni!)
            let fp = (fingerprint ?? "chrome").isEmpty ? "chrome" : proxyFieldEncode(fingerprint ?? "chrome")
            var parts = ["vless", safeHost, "\(safePort)", "uuid=\(uid)", "sni=\(sniVal)", "pbk=\(pbk)", "fp=\(fp)"]
            if let shortID, !shortID.isEmpty { parts.append("sid=\(proxyFieldEncode(shortID))") }
            if let flow, !flow.isEmpty { parts.append("flow=\(proxyFieldEncode(flow))") }
            if viaCisco == true { parts.append("cisco=1") }
            return parts.joined(separator: " ")
        case .anytls:
            let auth = (password ?? "").isEmpty ? "%00" : proxyFieldEncode(password!)
            var parts = ["anytls", safeHost, "\(safePort)", "auth=\(auth)"]
            if let sni, !sni.isEmpty { parts.append("sni=\(proxyFieldEncode(sni))") }
            if let pinSHA256, !pinSHA256.isEmpty { parts.append("pin=\(proxyFieldEncode(pinSHA256))") }
            if viaCisco == true { parts.append("cisco=1") }
            return parts.joined(separator: " ")
        case .ss2022:
            let m = (method ?? "").isEmpty ? "invalid" : proxyFieldEncode(method!)
            let auth = (password ?? "").isEmpty ? "%00" : proxyFieldEncode(password!)
            var parts = ["ss2022", safeHost, "\(safePort)", "method=\(m)", "auth=\(auth)"]
            if viaCisco == true { parts.append("cisco=1") }
            return parts.joined(separator: " ")
        case .tuic:
            let uid = (uuid ?? "").isEmpty ? "%00" : proxyFieldEncode(uuid!)
            let auth = (password ?? "").isEmpty ? "%00" : proxyFieldEncode(password!)
            var parts = ["tuic", safeHost, "\(safePort)", "uuid=\(uid)", "auth=\(auth)"]
            if let sni, !sni.isEmpty { parts.append("sni=\(proxyFieldEncode(sni))") }
            if let cc = congestionControl, !cc.isEmpty { parts.append("cc=\(proxyFieldEncode(cc))") }
            if let alpn, !alpn.isEmpty { parts.append("alpn=\(proxyFieldEncode(alpn.joined(separator: ",")))") }
            if let mode = udpRelayMode, !mode.isEmpty { parts.append("udpmode=\(proxyFieldEncode(mode))") }
            if let pinSHA256, !pinSHA256.isEmpty { parts.append("pin=\(proxyFieldEncode(pinSHA256))") }
            return parts.joined(separator: " ")
        case .vmess:
            let uid = (uuid ?? "").isEmpty ? "%00" : proxyFieldEncode(uuid!)
            let scy = (vmessSecurity ?? "auto").isEmpty ? "auto" : proxyFieldEncode(vmessSecurity ?? "auto")
            // A secret WS path (wsPathStamp != nil) must fail closed when unreadable;
            // never substitute "/" which would silently send traffic to the wrong path.
            let encodedPath: String
            if wsPathStamp != nil {
                encodedPath = (resolvedWsPath ?? "").isEmpty ? "%00" : proxyFieldEncode(resolvedWsPath!)
            } else {
                encodedPath = proxyFieldEncode(resolvedWsPath ?? wsPath ?? "/")
            }
            var parts = ["vmess", safeHost, "\(safePort)", "uuid=\(uid)", "scy=\(scy)", "wspath=\(encodedPath)"]
            if let wsHost, !wsHost.isEmpty { parts.append("wshost=\(proxyFieldEncode(wsHost))") }
            if vmessTLS == true {
                parts.append("tls=1")
                if let sni, !sni.isEmpty { parts.append("sni=\(proxyFieldEncode(sni))") }
                if let pinSHA256, !pinSHA256.isEmpty { parts.append("pin=\(proxyFieldEncode(pinSHA256))") }
            }
            if viaCisco == true { parts.append("cisco=1") }
            return parts.joined(separator: " ")
        case .socks5, .http:
            let h = Self.validHost(host) ? host : "invalid"
            var line = "\(kind.rawValue) \(h) \(safePort)"
            if let user = username, !user.isEmpty {
                let password = password ?? ""
                line += " \(proxyFieldEncode(user)) \(password.isEmpty ? "%00" : proxyFieldEncode(password))"
            }
            if viaCisco == true { line += " cisco=1" }
            return line
        }
    }
}

extension Array where Element == ProxyRoute {
    /// The list with the proxy at `from` placed at `to`; the ones in
    /// between shift by one (drag to reorder, DESIGN §一百二十二).
    func movingProxy(from: Int, to: Int) -> [ProxyRoute] {
        guard indices.contains(from), indices.contains(to), from != to else { return self }
        var routes = self
        routes.insert(routes.remove(at: from), at: to)
        return routes
    }
}

extension AppSettings {
    var proxiesOn: Bool { proxiesPaused != true }

    /// The proxies the background service gets, in order: proxy n in its
    /// status is the n-th of these.
    var activeProxyRoutes: [ProxyRoute] {
        guard proxiesOn else { return [] }
        let all = proxyRoutes ?? []
        let ruled = all.filter { $0.enabled && !$0.sites.isEmpty }
        // A backup runs even without sites of its own (spec/trojan-proxy.md §4.2).
        let backups = Set(ruled.compactMap(\.fallbackID))
        return all.filter { $0.enabled && (!$0.sites.isEmpty || backups.contains($0.id)) }
    }

    private var proxyServers: [String] {
        var seen = Set<String>()
        return activeProxyRoutes.filter { $0.unsupportedKind == nil }.map { $0.host.lowercased() }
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

    var proxyRuleText: String {
        (proxyServerDirectRules + proxyServerDNSLines + proxyLines).joined(separator: "\n")
    }

    var proxyLines: [String] {
        var out: [String] = []
        for (index, route) in activeProxyRoutes.enumerated() {
            let line = route.serverLine(
                password: ProxyPasswords.password(for: route),
                obfsPassword: ProxyPasswords.obfsPassword(for: route),
                uuid: ProxyPasswords.uuid(for: route),
                wsPath: ProxyPasswords.wsPath(for: route))
            out.append("proxy:\(index) " + line)
            out.append("proxyhealth:\(index) " + route.healthKey.uuidString)
            if let backup = route.fallbackID, backup != route.id,
               let target = activeProxyRoutes.firstIndex(where: { $0.id == backup }) {
                out.append("fallback:\(index):\(target)")
            }
            if let dns = route.dns?.wire { out.append("proxydns:\(index) " + dns) }
            let rules = route.sites.compactMap(ListRule.parse)
            for rule in rules {
                if case .network(let cidr) = rule { out.append("vianet:\(index):\(cidr)") }
            }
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

/// A proxy written as one line (parsed by the Rust core `ac_proxy_link_parse`).
/// Supports SOCKS5, HTTP, Hysteria2, Trojan, VLESS-Reality, AnyTLS, SS2022,
/// TUIC v5, and VMess-WS / WSS.
struct ProxyLink: Equatable, Decodable {
    var kind: ProxyRoute.Kind
    var host: String
    var port: Int
    var username: String?
    var password: String?
    var name: String?
    /// The type was not written: SOCKS5 was assumed (shown to the user).
    var assumedKind = false
    /// Managed protocol fields (parsed by the Rust core).
    var ports: String? = nil
    var sni: String? = nil
    var pinSHA256: String? = nil
    var obfs: String? = nil
    var obfsPassword: String? = nil
    var ech: String? = nil
    var upMbps: Int? = nil
    var downMbps: Int? = nil
    var hopSeconds: Int? = nil
    var uuid: String? = nil
    var publicKey: String? = nil
    var shortID: String? = nil
    var fingerprint: String? = nil
    var flow: String? = nil
    var method: String? = nil
    var alpn: [String]? = nil
    var congestionControl: String? = nil
    var udpRelayMode: String? = nil
    var security: String? = nil
    var wsHost: String? = nil
    var wsPath: String? = nil
    var tls: Bool? = nil
    var hysteriaSummary: String? = nil

    enum Parsed: Equatable {
        case link(ProxyLink)
        case problem(String)
        var link: ProxyLink? { if case .link(let value) = self { return value } else { return nil } }
        var problem: String? { if case .problem(let value) = self { return value } else { return nil } }
    }

    var summary: String {
        // The Rust core words all seven managed protocol links itself.
        if kind.isManaged, let hysteriaSummary { return hysteriaSummary }
        let address = host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"
        var text = "\(kind.label)\(assumedKind ? "（未写类型，按 SOCKS5）" : "") · \(address)"
        if let username { text += " · 用户 \(username)\(password == nil ? "" : "，带密码")" }
        return text
    }

    /// The line to show when editing: never the password, obfs-password, UUID,
    /// or tokenized WebSocket path query string.
    static func display(_ route: ProxyRoute) -> String {
        guard route.unsupportedKind == nil else { return "" }
        switch route.kind {
        case .hysteria2:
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
        case .trojan:
            var params: [String] = []
            if let sni = route.sni, !sni.isEmpty { params.append("sni=\(proxyFieldEncode(sni))") }
            if let pin = route.pinSHA256, !pin.isEmpty { params.append("pinSHA256=\(proxyFieldEncode(pin))") }
            let query = params.isEmpty ? "" : "?" + params.joined(separator: "&")
            return "trojan://\(route.host):\(route.port)\(query)"
        case .vless:
            var params = ["security=reality"]
            if let pbk = route.publicKey, !pbk.isEmpty { params.append("pbk=\(proxyFieldEncode(pbk))") }
            if let sni = route.sni, !sni.isEmpty { params.append("sni=\(proxyFieldEncode(sni))") }
            if let fp = route.fingerprint, !fp.isEmpty { params.append("fp=\(proxyFieldEncode(fp))") }
            if let sid = route.shortID, !sid.isEmpty { params.append("sid=\(proxyFieldEncode(sid))") }
            if let flow = route.flow, !flow.isEmpty { params.append("flow=\(proxyFieldEncode(flow))") }
            return "vless://\(route.host):\(route.port)?\(params.joined(separator: "&"))"
        case .anytls:
            var params: [String] = []
            if let sni = route.sni, !sni.isEmpty { params.append("sni=\(proxyFieldEncode(sni))") }
            if let pin = route.pinSHA256, !pin.isEmpty { params.append("pinSHA256=\(proxyFieldEncode(pin))") }
            let query = params.isEmpty ? "" : "?" + params.joined(separator: "&")
            return "anytls://\(route.host):\(route.port)\(query)"
        case .ss2022:
            let method = (route.method ?? "2022-blake3-aes-128-gcm")
            return "ss://\(proxyFieldEncode(method))@\(route.host):\(route.port)"
        case .tuic:
            var params: [String] = []
            if let sni = route.sni, !sni.isEmpty { params.append("sni=\(proxyFieldEncode(sni))") }
            if let cc = route.congestionControl, !cc.isEmpty { params.append("congestion_control=\(proxyFieldEncode(cc))") }
            if let alpn = route.alpn, !alpn.isEmpty { params.append("alpn=\(proxyFieldEncode(alpn.joined(separator: ",")))") }
            if let mode = route.udpRelayMode, !mode.isEmpty { params.append("udp_relay_mode=\(proxyFieldEncode(mode))") }
            if let pin = route.pinSHA256, !pin.isEmpty { params.append("pinSHA256=\(proxyFieldEncode(pin))") }
            let query = params.isEmpty ? "" : "?" + params.joined(separator: "&")
            return "tuic://\(route.host):\(route.port)\(query)"
        case .vmess:
            var params: [String] = []
            if let scy = route.vmessSecurity, !scy.isEmpty, scy != "auto" { params.append("scy=\(proxyFieldEncode(scy))") }
            if let wh = route.wsHost, !wh.isEmpty { params.append("host=\(proxyFieldEncode(wh))") }
            if let wp = route.wsPath, !wp.isEmpty, !wp.contains("?") { params.append("path=\(proxyFieldEncode(wp))") }
            if route.vmessTLS == true {
                params.append("tls=1")
                if let sni = route.sni, !sni.isEmpty { params.append("sni=\(proxyFieldEncode(sni))") }
                if let pin = route.pinSHA256, !pin.isEmpty { params.append("pinSHA256=\(proxyFieldEncode(pin))") }
            }
            let query = params.isEmpty ? "" : "?" + params.joined(separator: "&")
            return "vmess://\(route.host):\(route.port)\(query)"
        case .socks5, .http:
            let host = route.host.contains(":") ? "[\(route.host)]" : route.host
            let user = (route.username ?? "").isEmpty ? "" : proxyFieldEncode(route.username!) + "@"
            return "\(route.kind.rawValue)://\(user)\(host):\(route.port)"
        }
    }

    static func serverStillThroughCisco(host: String, settings: AppSettings) -> Bool {
        if settings.proxyServerDirectRules.contains("full:\(host.lowercased())") { return false }
        let isIP = isValidIPv4Address(host)
        if DirectSites.covering(DirectSites.sites(settings), host: isIP ? nil : host, address: isIP ? host : "") != nil {
            return false
        }
        if isIP {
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
