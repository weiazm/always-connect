import Foundation

@_silgen_name("ac_proxy_probe")
private func ac_proxy_probe(_ server: UnsafePointer<CChar>, _ rules: UnsafePointer<CChar>) -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_string_free")
private func probe_string_free(_ s: UnsafeMutablePointer<CChar>?)

/// Whether a proxy works (DESIGN.md §69.8): from a check made here (the
/// Rust core connects, completes the handshake and password, and asks the
/// proxy to open a site from its rules) or from the background service's
/// real connections through it, whichever is newer.
struct ProxyCheck: Equatable, Codable {
    enum Level: String, Codable { case ok, warn, fail, pending }
    var level: Level
    var text: String
    var millis: Int?
    var at: Date
    /// Reported by the background service from real connections.
    var fromTraffic = false
    /// The backup proxy now taking this one's sites (spec/trojan-proxy.md §4.2).
    var backup: String? = nil
    /// Currently reaching this proxy server through the own-connection Cisco VPN tunnel.
    var viaTunnel: Bool = false

    private enum CodingKeys: String, CodingKey {
        case level, text, millis, at, fromTraffic, backup, viaTunnel
    }

    init(level: Level, text: String, millis: Int? = nil, at: Date, fromTraffic: Bool = false, backup: String? = nil, viaTunnel: Bool = false) {
        self.level = level; self.text = text; self.millis = millis; self.at = at
        self.fromTraffic = fromTraffic; self.backup = backup; self.viaTunnel = viaTunnel
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        level = try c.decode(Level.self, forKey: .level)
        text = try c.decode(String.self, forKey: .text)
        millis = try c.decodeIfPresent(Int.self, forKey: .millis)
        at = try c.decode(Date.self, forKey: .at)
        fromTraffic = try c.decodeIfPresent(Bool.self, forKey: .fromTraffic) ?? false
        backup = try c.decodeIfPresent(String.self, forKey: .backup)
        viaTunnel = try c.decodeIfPresent(Bool.self, forKey: .viaTunnel) ?? false
    }

    /// The short form for a row or a tile: what it means, not how it
    /// failed (user 2026-11-25: "代理连不上就说连不上"). The reason is
    /// `text`, shown on hover and in the editor.
    var short: String {
        if level == .ok, viaTunnel {
            return millis.map { "经 Cisco · \($0) ms" } ?? "经 Cisco"
        }
        if level == .ok, let millis { return "正常 · \(millis) ms" }
        return statusLabel
    }

    var statusLabel: String {
        switch level {
        case .ok:
            if viaTunnel { return "经 Cisco" }
            return millis != nil || fromTraffic ? "正常" : Self.reachedOnly
        case .pending: return text
        case .warn: return backup.map { "改用「\($0)」" } ?? "部分网站打不开"
        case .fail: return "连不上"
        }
    }

    /// Only the proxy answered: its rules have no plain name to open, so
    /// there is no website time to show (§69.22).
    static let reachedOnly = "已连上，未测网站"

    static func decode(json: String) -> ProxyCheck {
        struct Out: Decodable { var level: String; var text: String; var millis: Int? }
        guard let out = try? JSONDecoder().decode(Out.self, from: Data(json.utf8)) else {
            return ProxyCheck(level: .fail, text: "检测没有结果", at: Date())
        }
        return ProxyCheck(level: Level(rawValue: out.level) ?? .fail, text: out.text, millis: out.millis, at: Date())
    }

    /// Blocks up to ~20 s: never on the main thread. For native Rust SOCKS5/HTTP.
    static func run(_ route: ProxyRoute, password: String?, obfsPassword: String? = nil,
                    uuid: String? = nil, wsPath: String? = nil) -> ProxyCheck {
        if route.unsupportedKind != nil {
            return ProxyCheck(level: .fail, text: "不支持的代理类型，请更新 App", at: Date())
        }
        if route.kind == .vmess, route.wsPathStamp != nil, (wsPath ?? "").isEmpty {
            return ProxyCheck(level: .fail, text: "读不到已保存的 WebSocket 路径凭据，请重新粘贴完整链接", at: Date())
        }
        let line = route.serverLine(password: password, obfsPassword: obfsPassword, uuid: uuid, wsPath: wsPath)
        let rules = route.probeRules
        guard let raw = ac_proxy_probe(line, rules) else {
            return ProxyCheck(level: .fail, text: "代理地址无效", at: Date())
        }
        defer { probe_string_free(raw) }
        return decode(json: String(cString: raw))
    }

    /// Async check for any proxy kind: SOCKS5 and HTTP run in-process (Rust);
    /// all seven managed protocols delegate to the background service over XPC.
    static func runAsync(_ route: ProxyRoute, password: String?, obfsPassword: String? = nil,
                         uuid: String? = nil, wsPath: String? = nil,
                         completion: @escaping (ProxyCheck) -> Void) {
        if route.unsupportedKind != nil {
            DispatchQueue.main.async {
                completion(ProxyCheck(level: .fail, text: "不支持的代理类型，请更新 App", at: Date()))
            }
            return
        }
        if route.kind == .vmess, route.wsPathStamp != nil, (wsPath ?? "").isEmpty {
            DispatchQueue.main.async {
                completion(ProxyCheck(level: .fail, text: "读不到已保存的 WebSocket 路径凭据，请重新粘贴完整链接", at: Date()))
            }
            return
        }
        if route.kind.isManaged {
            let line = route.serverLine(password: password, obfsPassword: obfsPassword, uuid: uuid, wsPath: wsPath)
            let rules = route.probeRules
            HelperClient.shared.probeManagedProxy(serverLine: line, rules: rules, completion: completion)
            return
        }
        DispatchQueue.global(qos: .userInitiated).async {
            let result = run(route, password: password, obfsPassword: obfsPassword, uuid: uuid, wsPath: wsPath)
            DispatchQueue.main.async { completion(result) }
        }
    }
}

extension ProxyRoute {
    /// What a check is given: the rules (their first plain name is the
    /// site) and the route's own DNS in the service's "proxydns:" form, so
    /// the check resolves the site the way traffic does (§八十三, §69.22).
    var probeRules: String {
        var lines = sites
        if let dns = dns?.wire { lines.append("proxydns:0 " + dns) }
        return lines.joined(separator: "\n")
    }
}

/// One proxy's recent results from the background service (split status).
struct ProxyTraffic: Decodable, Equatable {
    var proxy: Int?
    var key: String?
    var okAt: Double?
    var failedAt: Double?
    var reason: String?
    /// The backup (proxy index) now taking this proxy's sites (spec/trojan-proxy.md §4.2).
    var fallback: Int?
    /// Trojan: the server is reached through the Cisco tunnel now (§4.3).
    var tunnel: Bool?
    /// Skipped after a failed connection: its sites go to the later
    /// proxies whose rules also match them (DESIGN §一百二十二).
    var skipped: Bool?

    var latestFailed: Bool {
        guard let failedAt else { return false }
        return okAt.map { failedAt >= $0 } ?? true
    }
}

@_silgen_name("ac_proxy_health_now")
private func healthNow() -> Double
@_silgen_name("ac_proxy_health_begin")
private func healthBegin_c32(_ key: UnsafePointer<CChar>, _ now: Double, _ gap: Double, _ force: UInt32) -> UInt64
/// Bool and 8/16-bit values cross to Rust as 32-bit integers (DESIGN.md §79.5).
private func healthBegin(_ key: UnsafePointer<CChar>, _ now: Double, _ gap: Double, _ force: Bool) -> UInt64 { healthBegin_c32(key, now, gap, force ? 1 : 0) }
@_silgen_name("ac_proxy_health_finish")
private func healthFinish(_ key: UnsafePointer<CChar>, _ ticket: UInt64, _ now: Double) -> Int32
@_silgen_name("ac_proxy_health_traffic")
private func healthTraffic(_ key: UnsafePointer<CChar>, _ at: Double) -> Bool
@_silgen_name("ac_proxy_health_reset")
private func healthReset(_ now: Double)

/// The menu-bar process owns saved proxy checks. Settings mirrors these display
/// values over its inherited socket. Probe ordering and throttling live in Rust.
final class ProxyHealth: ObservableObject {
    static let shared = ProxyHealth()
    @Published private(set) var checks: [UUID: ProxyCheck] = [:]
    @Published private(set) var checking: Set<UUID> = []
    @Published private(set) var keys: [UUID: UUID] = [:]

    struct Snapshot: Codable {
        var checks: [UUID: ProxyCheck]
        var checking: Set<UUID>
    }

    var snapshot: Snapshot { Snapshot(checks: checks, checking: checking) }
    func apply(_ s: Snapshot) {
        if checks != s.checks { checks = s.checks }
        if checking != s.checking { checking = s.checking }
    }
    func preview(_ checks: [UUID: ProxyCheck]) { self.checks = checks }

    func invalidate() {
        healthReset(healthNow())
        apply(Snapshot(checks: [:], checking: []))
    }

    func configure(_ routes: [ProxyRoute]) {
        let next = routes.reduce(into: [UUID: UUID]()) { $0[$1.id] = $1.healthKey }
        if next != keys {
            keys = next
            invalidate()
        }
    }

    func check(_ routes: [ProxyRoute], force: Bool = false) {
        if AppRole.isSettings {
            if force {
                for route in routes { SettingsLink.shared.send("checkProxy", route.id.uuidString) }
            } else {
                SettingsLink.shared.send("checkProxies")
            }
            return
        }
        for route in routes where route.enabled && keys[route.id] == route.healthKey {
            let key = route.healthKey.uuidString
            let last = checks[route.id]?.level
            let gap: Double = route.kind.isManaged && last == .ok ? 30 : 2
            let ticket = healthBegin(key, healthNow(), gap, force)
            guard ticket != 0 else { continue }
            checking.insert(route.id)
            let finish: (ProxyCheck) -> Void = { result in
                let decision = healthFinish(key, ticket, healthNow())
                guard decision >= 0 else { return }
                self.checking.remove(route.id)
                if decision & 1 != 0 { self.checks[route.id] = result }
                if decision & 2 != 0 { self.check([route], force: true) }
            }
            if route.unsupportedKind != nil {
                finish(ProxyCheck(level: .fail, text: "不支持的代理类型，请更新 App", at: Date()))
            } else if route.kind.isManaged {
                // The service already holds the running entrance and secrets.
                HelperClient.shared.probeManagedProxy(serverLine: "saved-managed " + key,
                    rules: route.probeRules, completion: finish)
            } else {
                ProxyCheck.runAsync(route, password: ProxyPasswords.password(for: route), completion: finish)
            }
        }
    }

    func merge(_ rows: [ProxyTraffic], routes: [ProxyRoute]) {
        guard !AppRole.isSettings else { return }
        let byKey = routes.reduce(into: [String: ProxyRoute]()) {
            $0[$1.healthKey.uuidString.replacingOccurrences(of: "-", with: "").lowercased()] = $1
        }
        for row in rows {
            guard let key = row.key, let route = byKey[key], keys[route.id] == route.healthKey else { continue }
            let failed = (row.failedAt ?? 0) >= (row.okAt ?? 0)
            guard let observed = failed ? row.failedAt : row.okAt,
                  healthTraffic(route.healthKey.uuidString, observed) else { continue }
            let at = Date().addingTimeInterval(observed - healthNow())
            let backup = row.fallback.flatMap { routes.indices.contains($0) ? routes[$0].name : nil }
            if failed, let backup {
                checks[route.id] = ProxyCheck(level: .warn, text: "连不上，正在改用「\(backup)」：" + (row.reason ?? "原因不明"),
                                              at: at, fromTraffic: true, backup: backup)
            } else if failed, row.skipped == true {
                checks[route.id] = ProxyCheck(level: .warn,
                                              text: "连不上，也命中排在后面代理的网站正改走后面的代理：" + (row.reason ?? "原因不明"),
                                              at: at, fromTraffic: true, backup: "后面的代理")
            } else if failed {
                checks[route.id] = ProxyCheck(level: .warn, text: "最近一次经它失败：" + (row.reason ?? "原因不明"),
                                              at: at, fromTraffic: true)
            } else if row.tunnel == true {
                checks[route.id] = ProxyCheck(level: .ok, text: "本地网络连不上服务器，正经 Cisco 连接", at: at, fromTraffic: true, viaTunnel: true)
            } else if checks[route.id]?.level != .ok || checks[route.id]?.viaTunnel == true {
                checks[route.id] = ProxyCheck(level: .ok, text: "最近经它的连接正常", at: at, fromTraffic: true, viaTunnel: false)
            }
        }
    }

    /// The panel tile's line for the proxies in use.
    /// `millis: false` for the panel row: the number is in the speed card.
    func summary(_ routes: [ProxyRoute], millis: Bool = true) -> (text: String, level: ProxyCheck.Level?) {
        guard !routes.isEmpty else { return ("未启用", nil) }
        let results = routes.map { checks[$0.id] }
        let allOK = results.allSatisfy { $0?.level == .ok }
        if results.count > 1 {
            let labels = results.map { check in
                check?.backup != nil ? "改用备用" : check?.level == .pending ? "等待连接" : check?.statusLabel ?? "检测中"
            }
            let groups = ["正常", "经 Cisco", ProxyCheck.reachedOnly, "连不上", "改用备用", "部分网站打不开", "等待连接", "检测中"].compactMap { label -> String? in
                let count = labels.filter { $0 == label }.count
                return count > 0 ? "\(count) 个\(label)" : nil
            }
            if groups.count > 1 {
                let hasIssue = results.contains { $0?.level == .fail || $0?.level == .warn }
                return (groups.joined(separator: " · "), allOK ? .ok : hasIssue ? .warn : .pending)
            }
        }
        if results.contains(where: { $0?.level == .fail }) { return ("连不上", .fail) }
        if let warn = results.compactMap({ $0 }).first(where: { $0.level == .warn }) { return (warn.statusLabel, .warn) }
        if let waiting = results.compactMap({ $0 }).first(where: { $0.level == .pending }) { return (waiting.short, .pending) }
        if allOK {
            if results.contains(where: { $0?.viaTunnel == true }) {
                let fastest = results.compactMap { $0?.millis }.min()
                return ((millis ? fastest : nil).map { "经 Cisco · \($0) ms" } ?? "经 Cisco", .ok)
            }
            let fastest = results.compactMap { $0?.millis }.min()
            return ((millis ? fastest : nil).map { "正常 · \($0) ms" } ?? results[0]?.statusLabel ?? "正常", .ok)
        }
        return ("检测中…", nil)
    }
}
