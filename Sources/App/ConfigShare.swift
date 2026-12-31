import Foundation

@_silgen_name("ac_share_export")
private func ac_share_export(_ request: UnsafePointer<CChar>) -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_share_preview")
private func ac_share_preview(_ request: UnsafePointer<CChar>) -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_share_apply")
private func ac_share_apply(_ request: UnsafePointer<CChar>) -> UnsafeMutablePointer<CChar>?

/// Sharing settings as one commented file (DESIGN §七十五). The file text,
/// its reading and what an import adds are the Rust core's
/// (core/src/config_share.rs); this side hands over this Mac's settings,
/// parses pasted proxy links with the proxy editor's own parser, writes
/// the result and tells the background service, as the pages do.
enum ConfigShare {
    // MARK: This Mac's settings, as the core reads them

    struct WireProxy: Encodable {
        var id: String
        var name: String
        var kind: String
        var host: String
        var port: Int
        var username: String?
        var password: String?
        var ports: String?
        var sni: String?
        var pin_sha256: String?
        var obfs: String?
        var obfs_password: String?
        var ech: String?
        var up_mbps: Int?
        var down_mbps: Int?
        var hop_seconds: Int?
        var uuid: String?
        var public_key: String?
        var short_id: String?
        var fingerprint: String?
        var flow: String?
        var method: String?
        var alpn: String?
        var congestion_control: String?
        var udp_relay_mode: String?
        var vmess_security: String?
        var ws_host: String?
        var ws_path: String?
        var ws_path_secret: Bool
        var vmess_tls: Bool?
        var fallback_id: String?
        var via_cisco: Bool?
        var sites: [String]
        var exceptions: [String]
        var dns: DNSOverride?
    }

    struct WireServer: Codable {
        var id: String?
        var name: String
        var address: String
        var cisco_name: String?
    }

    struct WireCisco: Encodable {
        var servers: [WireServer]
        var selected: String
        var group: String
    }

    struct WireGeneral: Encodable {
        var drop_protection: Bool
        var auto_lan: Bool
        var auto_connect_on_launch: Bool
        var approval_card: Bool
        var site_lists_auto_update: Bool
    }

    struct Local: Encodable {
        var direct_sites: [DirectSite]
        var direct_exceptions: [String]
        var proxies: [WireProxy]
        var egress: [EgressProtection.Group]
        var cisco: WireCisco
        var general: WireGeneral
        /// 「连接」: the own connection's DNS and internal suffixes (§83).
        var tunnel_dns: TunnelDNSSettings?
    }

    /// `secrets`: the proxies' passwords, read from the keychain (only for
    /// full links on export; at most one keychain question per run).
    static func local(secrets: Bool = false) -> Local {
        let settings = ProfileStore.loadAppSettings()
        let profile = ProfileStore.loadProfile()
        let proxies = (settings.proxyRoutes ?? []).filter { $0.unsupportedKind == nil }.map { r -> WireProxy in
            let resolvedPath = secrets ? ProxyPasswords.wsPath(for: r) : (r.wsPathStamp != nil ? nil : r.wsPath)
            return WireProxy(
                id: r.id.uuidString, name: r.name, kind: r.kind.rawValue, host: r.host, port: r.port,
                username: r.username, password: secrets ? ProxyPasswords.password(for: r) : nil,
                ports: r.hysteriaPorts, sni: r.sni, pin_sha256: r.pinSHA256, obfs: r.obfs,
                obfs_password: secrets ? ProxyPasswords.obfsPassword(for: r) : nil, ech: r.ech,
                up_mbps: r.upMbps, down_mbps: r.downMbps, hop_seconds: r.hopSeconds,
                uuid: secrets ? ProxyPasswords.uuid(for: r) : nil,
                public_key: r.publicKey, short_id: r.shortID, fingerprint: r.fingerprint, flow: r.flow,
                method: r.method, alpn: r.alpn?.joined(separator: ","),
                congestion_control: r.congestionControl, udp_relay_mode: r.udpRelayMode,
                vmess_security: r.vmessSecurity, ws_host: r.wsHost, ws_path: resolvedPath,
                ws_path_secret: r.wsPathStamp != nil,
                vmess_tls: r.vmessTLS,
                fallback_id: r.fallbackID?.uuidString, via_cisco: r.viaCisco,
                sites: r.sites, exceptions: r.exceptions ?? [], dns: r.dns)
        }
        let egress = (settings.egressProtection ?? EgressProtection()).withoutExpandedMatches.groups
        return Local(
            direct_sites: DirectSites.sites(settings),
            direct_exceptions: settings.directExceptions ?? [],
            proxies: proxies,
            egress: egress,
            cisco: WireCisco(servers: profile.servers.map {
                WireServer(id: $0.id.uuidString, name: $0.name, address: $0.address, cisco_name: $0.ciscoName)
            }, selected: profile.server, group: profile.group),
            general: WireGeneral(drop_protection: settings.isDropProtectionOn, auto_lan: settings.isAutoLANOn,
                                 auto_connect_on_launch: profile.autoConnectOnLaunch,
                                 approval_card: settings.isApprovalCardOn,
                                 site_lists_auto_update: settings.isSiteListsAutoUpdateOn),
            tunnel_dns: settings.tunnelDNS)
    }

    // MARK: Export

    struct ExportRequest: Encodable {
        var local: Local
        var direct: Bool
        var proxies: [String]
        var egress: [UInt32]
        var cisco: Bool
        var general: Bool
        var tunnel_dns: Bool
        var full_links: Bool
        var app_version: String
        var date: String
    }

    struct Exported: Decodable, Equatable {
        var text: String
        var to_fill: Int
        var contains_secrets: Bool
        var renamed: [String]
    }

    static func export(_ request: ExportRequest) -> Exported? {
        GeoData.prepare()
        return CiscoProfiles.callJSON(ac_share_export, request)
    }

    static var today: String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "yyyy-MM-dd"
        return f.string(from: Date())
    }

    // MARK: Import

    struct Item: Decodable, Hashable {
        var text: String
        var new: Bool
    }

    struct Preview: Decodable {
        struct Direct: Decodable {
            var rules: [Item]
            var exceptions: [Item]
            var groups: [Group]
            var added_rules: Int
            var added_exceptions: Int
        }
        struct Group: Decodable, Hashable {
            var name: String
            var rules: [Item]
        }
        struct Proxy: Decodable, Identifiable {
            var index: Int
            var name: String
            var import_name: String
            var kind: String
            var link: String
            var complete: Bool
            var hint: String
            var rules: [String]
            var exceptions: [String]
            /// The proxy's own DNS in words; nil = 代理端解析.
            var dns: String?
            var id: Int { index }
        }
        struct Egress: Decodable, Hashable {
            var name: String
            var import_name: String
            var rules: [String]
            var exceptions: [String]
            var countries: [String]
            var unverified: String
            /// The rule's own DNS in words; nil = 隧道 DNS.
            var dns: String?
        }
        /// 「连接」's DNS from the file against this Mac's.
        struct Tunnel: Decodable {
            var dns: String
            var local: String?
            var replaces: Bool
            var same: Bool
            var rules: [Item]

            func shouldImport(allowReplacement: Bool = false) -> Bool {
                !same && (!replaces || allowReplacement)
            }
        }
        struct Server: Decodable, Hashable {
            var name: String
            var cisco_entry: String?
            var address: String?
            var new: Bool
        }
        struct Cisco: Decodable {
            var servers: [Server]
            var added: Int
            var group: String?
            var selected: String?
        }
        var ok: Bool
        var error: String?
        var legacy_egress: Bool
        var app_version: String
        var exported: String
        var contains_secrets: Bool
        var direct: Direct?
        var proxies: [Proxy]
        var egress: [Egress]
        var cisco: Cisco?
        var general: [GeneralChange]
        var tunnel_dns: Tunnel?
        var skipped: [String]
    }

    struct GeneralChange: Decodable, Hashable {
        var key: String
        var local: Bool
        var file: Bool

        var label: String {
            switch key {
            case "drop_protection": return "断线保护"
            case "auto_lan": return "本地局域网直连"
            case "auto_connect_on_launch": return "打开 App 时自动连接"
            case "approval_card": return "等手机批准时在菜单栏下提醒"
            default: return "网站清单每天自动更新"
            }
        }
    }

    private struct PreviewRequest: Encodable {
        var text: String
        var local: Local
        var reject_unknown_fields: Bool
    }

    static func preview(_ text: String, rejectUnknownFields: Bool = false) -> Preview? {
        GeoData.prepare()
        let normalized = text.precomposedStringWithCanonicalMapping
        return CiscoProfiles.callJSON(ac_share_preview,
                                     PreviewRequest(text: normalized, local: local(), reject_unknown_fields: rejectUnknownFields))
    }

    private struct ApplyRequest: Encodable {
        var text: String
        var local: Local
        var direct: Bool
        var egress: Bool
        var cisco: Bool
        var general: Bool
        var tunnel_dns: Bool
        var proxies: [Int]
    }

    private struct NewProxy: Decodable {
        var index: Int
        var name: String
        var kind: String
        var sites: [String]
        var exceptions: [String]
        var dns: DNSOverride?
        /// The file index of the imported backup proxy (spec/trojan-proxy.md §4.2).
        var fallback: Int?
        var via_cisco: Bool?
    }

    private struct Applied: Decodable {
        var ok: Bool
        var error: String?
        var direct_sites: [DirectSite]?
        var direct_exceptions: [String]?
        var proxies: [NewProxy]
        var egress_groups: [EgressProtection.Group]
        var cisco_servers: [WireServer]?
        var selected: String?
        var group: String?
        var general: [GeneralChange]
        var tunnel_dns: TunnelDNSSettings?
        var added_rules: Int
        var added_exceptions: Int
        var added_servers: Int
    }

    /// What the user picked on the import sheet.
    struct Choices {
        var direct = true
        var proxies = true
        var egress = true
        var cisco = true
        var general = false
        /// 「连接」's DNS and company DNS rules.
        var tunnelDNS = false
        /// The link pasted for each proxy (file index), maybe empty.
        var links: [Int: String] = [:]
    }

    /// A pasted link as the proxy editor reads it; links still carrying
    /// the file's `{…}` placeholders are refused.
    static func parseLink(_ text: String) -> ProxyLink.Parsed? {
        let link = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !link.isEmpty else { return nil }
        if link.contains("{") || link.contains("}") { return .problem("链接里还有没填的 {…}，请换成你自己的完整链接") }
        return ProxyLink.parse(link)
    }

    /// Everything the import changed, to put back.
    struct Undo {
        var profile: Profile
        var settings: AppSettings
        var egress: EgressProtection
        var newProxies: [ProxyRoute]
    }

    struct Outcome {
        var line: String
        var undo: Undo?
        var partial = false
    }

    /// Writes what the core computed. Only adds: nothing this Mac had is
    /// removed or changed, except the general switches the user ticked.
    static func importNow(_ text: String, choices: Choices, completion: @escaping (Outcome) -> Void) {
        GeoData.prepare()
        let normalized = text.precomposedStringWithCanonicalMapping
        let before = local()
        let request = ApplyRequest(text: normalized, local: before, direct: choices.direct, egress: choices.egress,
                                   cisco: choices.cisco, general: choices.general, tunnel_dns: choices.tunnelDNS,
                                   proxies: choices.proxies ? Array(choices.links.keys).sorted() : [])
        guard let applied: Applied = CiscoProfiles.callJSON(ac_share_apply, request), applied.ok else {
            completion(Outcome(line: "没有导入：这个文件读不出来了，请重新选一次。", undo: nil))
            return
        }
        let oldProfile = ProfileStore.loadProfile()
        var settings = ProfileStore.loadAppSettings()
        let oldSettings = settings
        let oldEgress = settings.egressProtection ?? EgressProtection()

        // Proxies: build all routes and commit every proxy credential in ONE
        // atomic vault write before mutating settings (spec/sing-box-proxy.md §4).
        var importItems: [(route: ProxyRoute, link: ProxyLink?)] = []
        var linked = 0
        for np in applied.proxies {
            var route = ProxyRoute(name: np.name, kind: ProxyRoute.Kind(rawValue: np.kind) ?? .socks5,
                                   host: "", port: 0, sites: np.sites, enabled: false)
            route.exceptions = np.exceptions.isEmpty ? nil : np.exceptions
            route.dns = np.dns
            route.viaCisco = np.via_cisco == true && route.kind.supportsViaCisco ? true : nil
            var parsedLink: ProxyLink? = nil
            if let parsed = choices.links[np.index].flatMap(parseLink), let l = parsed.link {
                route.applyProtocolFields(from: l)
                route.viaCisco = np.via_cisco == true && route.kind.supportsViaCisco ? true : nil
                route.enabled = true
                parsedLink = l
                linked += 1
            }
            importItems.append((route: route, link: parsedLink))
        }
        guard ProxyPasswords.commitImportBatch(&importItems) else {
            completion(Outcome(line: "没有导入：保存代理凭据到钥匙串失败，原有设置未改动。", undo: nil))
            return
        }
        var newRoutes = importItems.map(\.route)
        // Backups name proxies of the same file, by file index.
        let idByIndex = Dictionary(uniqueKeysWithValues: zip(applied.proxies.map(\.index), newRoutes.map(\.id)))
        for (i, np) in applied.proxies.enumerated() {
            if let backup = np.fallback, let id = idByIndex[backup], id != newRoutes[i].id { newRoutes[i].fallbackID = id }
        }

        if let sites = applied.direct_sites {
            settings.directSites = sites
            settings.directGroups = nil
            settings.directCustom = nil
        }
        if let exceptions = applied.direct_exceptions { settings.directExceptions = exceptions.isEmpty ? nil : exceptions }
        if !newRoutes.isEmpty { settings.proxyRoutes = (settings.proxyRoutes ?? []) + newRoutes }
        var profile = oldProfile
        var dropChanged = false
        var egressOffWithDrop = false
        for change in applied.general {
            switch change.key {
            case "drop_protection":
                settings.dropProtection = change.file
                dropChanged = true
                if !change.file, settings.egressProtection?.enabled == true {
                    settings.egressProtection?.enabled = false
                    egressOffWithDrop = true
                }
            case "auto_lan": settings.autoLAN = change.file
            case "auto_connect_on_launch": profile.autoConnectOnLaunch = change.file
            case "approval_card": settings.approvalCard = change.file
            case "site_lists_auto_update": settings.siteListsAutoUpdate = change.file
            default: break
            }
        }
        // The own connection's DNS: an older background service cannot read
        // it (the 「连接」 page checks the same before saving).
        var tunnelNote: String?
        if let tunnel = applied.tunnel_dns {
            if HelperInstaller.installedHelperMatchesBundle {
                settings.tunnelDNS = tunnel
            } else {
                tunnelNote = "Cisco 的 DNS 没有导入（先在「通用」里更新后台服务，再导入一次）"
            }
        }
        guard ProfileStore.saveAppSettings(settings, updatingEgress: egressOffWithDrop) else {
            ProxyPasswords.delete(for: newRoutes)
            completion(Outcome(line: "没有导入：\(ProfileStore.lastSaveFailure ?? "保存设置失败。")", undo: nil))
            return
        }

        if let servers = applied.cisco_servers {
            profile.servers = servers.map {
                ServerEntry(id: $0.id.flatMap(UUID.init(uuidString:)) ?? UUID(), name: $0.name,
                            address: $0.address, ciscoName: $0.cisco_name)
            }
        }
        if let selected = applied.selected { profile.server = selected }
        if let group = applied.group { profile.group = group }
        if profile != oldProfile, !ProfileStore.saveProfile(profile) {
            ProxyPasswords.delete(for: newRoutes)
            _ = ProfileStore.saveAppSettings(oldSettings, updatingEgress: egressOffWithDrop)
            completion(Outcome(line: "没有导入：\(ProfileStore.lastSaveFailure ?? "保存设置失败。")", undo: nil))
            return
        }

        if profile.server != oldProfile.server || profile.group != oldProfile.group { HelperClient.shared.loginSettingsSaved() }
        notify(dropChanged: dropChanged, approvalChanged: applied.general.contains { $0.key == "approval_card" })

        var parts: [String] = []
        if applied.added_rules > 0 { parts.append("\(applied.added_rules) 条直连规则") }
        if applied.added_exceptions > 0 { parts.append("\(applied.added_exceptions) 条直连例外") }
        if !newRoutes.isEmpty {
            parts.append("\(newRoutes.count) 个代理" + (linked < newRoutes.count ? "（\(newRoutes.count - linked) 个待填链接）" : ""))
        }
        if applied.added_servers > 0 { parts.append("\(applied.added_servers) 台 Cisco 服务器") }
        if !applied.general.isEmpty { parts.append("\(applied.general.count) 项通用开关") }
        if applied.tunnel_dns != nil && tunnelNote == nil { parts.append("Cisco 的 DNS") }
        let undo = Undo(profile: oldProfile, settings: oldSettings, egress: oldEgress, newProxies: newRoutes)

        func finish(egressImported: Bool = false, egressNote: String? = nil) {
            let notes = [egressNote, tunnelNote].compactMap { $0 }
            var saved = parts
            if egressImported {
                saved.append("\(applied.egress_groups.count) 条出口保护（已暂停）")
            }
            let imported = saved.isEmpty ? nil : "已导入：" + saved.joined(separator: "、")
            var line = ([imported].compactMap { $0 } + notes).joined(separator: "；")
            if line.isEmpty { line = "没有可以加的：文件里的内容你都有了。" }
            if egressImported { line += "。重新开启新规则时需要确认出口" }
            if !newRoutes.isEmpty || !applied.egress_groups.isEmpty, let hint = hiddenHint(settings) { line += "。" + hint }
            completion(Outcome(line: line, undo: undo, partial: !notes.isEmpty))
        }
        guard !applied.egress_groups.isEmpty else { finish(); return }
        var egress = ProfileStore.loadAppSettings().egressProtection ?? EgressProtection()
        let previous = egress
        egress.groups += applied.egress_groups
        HelperClient.shared.saveEgress(egress, replacing: previous) { ok in
            DispatchQueue.main.async {
                finish(egressImported: ok,
                       egressNote: ok ? nil : "出口保护没有导入（现在不能改出口保护，断开 Cisco 后再导入一次即可）")
            }
        }
    }

    /// Puts the settings back as they were before the import.
    static func undo(_ undo: Undo, completion: @escaping (Bool) -> Void) {
        let current = ProfileStore.loadAppSettings()
        let dropChanged = current.isDropProtectionOn != undo.settings.isDropProtectionOn
        let approvalChanged = current.isApprovalCardOn != undo.settings.isApprovalCardOn
        let client = HelperClient.shared
        let needsRuleReply = client.state != .disconnected || client.proxyOnlyRunning
        ProfileStore.saveAppSettings(undo.settings)
        let served = ProfileStore.loadProfile()
        ProfileStore.saveProfile(undo.profile)
        if served.server != undo.profile.server || served.group != undo.profile.group { client.loginSettingsSaved() }
        ProxyPasswords.delete(for: undo.newProxies)

        // Keep the imported protection in force until the service has taken
        // the restored split rules. Never report a live rollback on a timeout.
        notify(dropChanged: dropChanged, approvalChanged: approvalChanged) { taken in
            guard !needsRuleReply || taken == true else { completion(false); return }
            let egressNow = ProfileStore.loadAppSettings().egressProtection ?? EgressProtection()
            guard egressNow != undo.egress else { completion(true); return }
            client.saveEgress(undo.egress, replacing: egressNow) { ok in
                DispatchQueue.main.async { completion(ok) }
            }
        }
    }

    /// The same pushes the split, proxy and connection pages make after saving.
    private static func notify(dropChanged: Bool, approvalChanged: Bool, rulesTaken: ((Bool?) -> Void)? = nil) {
        // The menu process reads these values when it receives the action.
        ProfileStore.syncPreferences()
        DirectList.pushNetworks()
        if dropChanged { HelperClient.shared.dropProtectionChanged() }
        if approvalChanged { ApprovalPrompt.shared.settingsChanged() }
        HelperClient.shared.pushDirectDomains(completion: rulesTaken)
    }

    /// Why the imported proxies or protections will not work yet, if so.
    private static func hiddenHint(_ settings: AppSettings) -> String? {
        settings.isDropProtectionOn ? nil : "出口保护要先打开断线保护"
    }
}
