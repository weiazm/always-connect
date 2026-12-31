import AppKit
import Darwin
import ServiceManagement

extension ActionDispatcher {
    /// Writable CLI keys advertised by the JSON config inventory.
    static let configKeys = [
        "cisco.group", "cisco.selected", "cisco.server",
        "egress.rule",
        "general.approval_card", "general.auto_connect_on_launch", "general.auto_lan", "general.drop_protection",
        "general.site_lists_auto_update",
        "local.direct_paused", "local.egress_enabled", "local.egress_half_life",
        "local.egress_prefetch", "local.egress_steer", "local.global_hotkey_enabled", "local.hotkey",
        "local.login_item", "local.notification_aggregation", "local.on_demand", "local.on_demand_enabled",
        "local.on_demand_rules", "local.proxies_paused", "local.proxy_enabled", "local.proxy_order",
        "local.split_direct", "local.split_proxy",
        "proxy.cisco", "proxy.dns", "proxy.exceptions", "proxy.fallback", "proxy.rules",
        "split.direct.exceptions", "split.direct.group", "split.direct.rules",
        "tunnel_dns", "tunnel_dns.dns", "tunnel_dns.rules",
    ]

    static func setConfig(_ key: String, value: String, source: Source, finish: @escaping (Reply) -> Void) {
        var profile = ProfileStore.loadProfile()
        let selected = profile.server
        var settings = ProfileStore.loadAppSettings()
        let oldSettings = settings
        let on = switchValue(value)
        let invalid = Reply.failure("usage", "这个设置键或值无效。")

        switch key {
        case "general.drop_protection", "local.direct_paused", "local.proxies_paused",
             "local.split_direct", "local.split_proxy", "local.egress_enabled":
            guard let on else { finish(invalid); return }
            let action: String
            switch key {
            case "general.drop_protection": action = "drop-protection.set"
            case "local.direct_paused", "local.split_direct": action = "split.direct.set"
            case "local.proxies_paused", "local.split_proxy": action = "split.proxy.set"
            default: action = "egress.set"
            }
            let pausedKey = key == "local.direct_paused" || key == "local.proxies_paused"
            dispatch(action, args: ["on": pausedKey ? !on : on], source: source, completion: finish)
            return
        case "cisco.selected":
            dispatch("server.switch", args: ["name": value], source: source, completion: finish)
            return
        case "general.auto_lan":
            guard let on else { finish(invalid); return }
            settings.autoLAN = on
        case "general.auto_connect_on_launch":
            guard let on else { finish(invalid); return }
            profile.autoConnectOnLaunch = on
            guard ProfileStore.saveProfile(profile) else { finish(.failure("failed", ProfileStore.lastSaveFailure ?? "保存设置失败。")); return }
        case "general.approval_card":
            guard let on else { finish(invalid); return }
            settings.approvalCard = on
        case "general.site_lists_auto_update":
            guard let on else { finish(invalid); return }
            settings.siteListsAutoUpdate = on
        case "local.notification_aggregation":
            guard let on else { finish(invalid); return }
            settings.notificationAggregation = on
        case "local.global_hotkey_enabled":
            guard let on else { finish(invalid); return }
            settings.globalHotkeyEnabled = on
        case "local.login_item":
            guard let on else { finish(invalid); return }
            do {
                if on { try SMAppService.mainApp.register() }
                else { try SMAppService.mainApp.unregister() }
            } catch {
                finish(.failure("failed", source == .ui ? "设置失败：\(error.localizedDescription)" : "无法修改系统登录项。"))
                return
            }
        case "local.hotkey":
            let hotkey = decode(Hotkey.self, value)
            if value != "null" {
                guard let hotkey, hotkey.modifiers != 0,
                      hotkey.modifiers & ~NSEvent.ModifierFlags.deviceIndependentFlagsMask.rawValue == 0
                else { finish(invalid); return }
            }
            settings.hotkeyKeyCode = hotkey?.code
            settings.hotkeyModifiers = hotkey?.modifiers
            settings.hotkeyCharacters = hotkey?.characters
        case "local.on_demand_enabled":
            guard let on else { finish(invalid); return }
            settings.onDemandEnabled = on
        case "local.on_demand_rules":
            guard let rules = decode([OnDemandRule].self, value), validOnDemandRules(rules) else {
                finish(invalid)
                return
            }
            settings.onDemandRules = rules
        case "local.on_demand":
            guard let config = decode(OnDemandSettingsValue.self, value), validOnDemandRules(config.rules) else {
                finish(invalid)
                return
            }
            settings.onDemandEnabled = config.enabled
            settings.onDemandRules = config.rules
        case "cisco.group":
            guard case .success(let cleanedGroup) = CredentialInput.sanitizeSingleLine(value, fieldLabel: "登录组"),
                  cleanedGroup.rangeOfCharacter(from: .controlCharacters) == nil else { finish(invalid); return }
            let changed = profile.group != cleanedGroup
            profile.group = cleanedGroup
            guard ProfileStore.saveProfile(profile) else { finish(.failure("failed", ProfileStore.lastSaveFailure ?? "保存设置失败。")); return }
            if changed { HelperClient.shared.credentialsChanged() }
        case "cisco.server":
            guard let servers = decode([ShareServer].self, value),
                  Set(servers.map(\.name)).count == servers.count,
                  servers.allSatisfy({ !$0.name.isEmpty && !$0.address.isEmpty
                      && $0.address.rangeOfCharacter(from: .controlCharacters) == nil }) else {
                finish(invalid)
                return
            }
            let entries = servers.map { item in
                var entry = profile.servers.first { $0.name == item.name && $0.address == item.address }
                    ?? ServerEntry(name: item.name, address: item.address)
                entry.ciscoName = item.cisco_entry
                return entry
            }
            if let removed = profile.servers.first(where: { $0.target == profile.server }),
               !entries.contains(where: { $0.target == removed.target }) {
                profile.server = entries.first?.target ?? ""
            } else if profile.server.isEmpty {
                profile.server = entries.first?.target ?? ""
            }
            profile.servers = entries
            guard ProfileStore.saveProfile(profile) else { finish(.failure("failed", ProfileStore.lastSaveFailure ?? "保存设置失败。")); return }
            if profile.server != selected { HelperClient.shared.loginSettingsSaved() }
        case "local.server_list" where source == .ui:
            guard let edit = decode(ServerListEdit.self, value) else { finish(invalid); return }
            profile.servers = edit.entries
            profile.server = edit.selected
            for entry in edit.dismissed where !entry.isEmpty && !profile.dismissedCisco.contains(entry) {
                profile.dismissedCisco.append(entry)
            }
            guard ProfileStore.saveProfile(profile) else { finish(.failure("failed", ProfileStore.lastSaveFailure ?? "保存设置失败。")); return }
            if profile.server != selected { HelperClient.shared.loginSettingsSaved() }
        case "local.login_certificate" where source == .ui:
            if value == "null" { settings.clientCertificate = nil }
            else if let certificate = decode(String.self, value) { settings.clientCertificate = certificate }
            else { finish(invalid); return }
        case "local.secure_mode" where source == .ui:
            profile.defaultMode = .secure
            guard ProfileStore.saveProfile(profile) else { finish(.failure("failed", ProfileStore.lastSaveFailure ?? "保存设置失败。")); return }
        case "local.wizard_completed" where source == .ui:
            guard let on else { finish(invalid); return }
            settings.wizardCompleted = on
        case "split.direct.rules":
            guard let lines = decode([String].self, value), let rules = normalizedRules(lines) else {
                finish(invalid)
                return
            }
            let groups = DirectSites.sites(settings).filter { $0.domains != [$0.name] }
            settings.directSites = rules.map { DirectSite(name: $0, domains: [$0]) } + groups
            settings.directGroups = nil
            settings.directCustom = nil
        case "split.direct.group":
            guard let groups = decode([DirectGroup].self, value),
                  groups.allSatisfy({ !$0.name.isEmpty && normalizedRules($0.rules)?.isEmpty == false }) else {
                finish(invalid)
                return
            }
            let rules = DirectSites.sites(settings).filter { $0.domains == [$0.name] }
            settings.directSites = rules + groups.map { DirectSite(name: $0.name, domains: normalizedRules($0.rules) ?? []) }
            settings.directGroups = nil
            settings.directCustom = nil
        case "split.direct.exceptions":
            guard let lines = decode([String].self, value), let rules = normalizedRules(lines) else {
                finish(invalid)
                return
            }
            settings.directExceptions = rules.isEmpty ? nil : rules
        case "local.direct_sites" where source == .ui:
            guard let sites = decode([DirectSite].self, value) else { finish(invalid); return }
            settings.directSites = sites.map {
                DirectSite(name: ListRule.normalizeRuleText($0.name),
                           domains: $0.domains.map(ListRule.normalizeRuleText))
            }
            settings.directGroups = nil
            settings.directCustom = nil
        case "local.proxy_routes" where source == .ui:
            guard let routes = decode([ProxyRoute].self, value) else { finish(invalid); return }
            settings.proxyRoutes = routes.map { route in
                var route = route
                route.sites = route.sites.map(ListRule.normalizeRuleText)
                route.exceptions = route.exceptions?.map(ListRule.normalizeRuleText)
                return route
            }
        case "proxy.cisco", "proxy.rules", "proxy.exceptions", "proxy.fallback", "proxy.dns", "local.proxy_enabled", "local.proxy_order":
            guard editProxies(key, value: value, settings: &settings) else { finish(invalid); return }
        case "tunnel_dns", "tunnel_dns.dns", "tunnel_dns.rules":
            setTunnelDNS(key, value: value, finish: finish)
            return
        case "egress.rule":
            let before = settings.egressProtection ?? EgressProtection()
            guard let after = editEgressRules(value, before: before) else { finish(invalid); return }
            saveEgress(after, previous: before, finish: finish)
            return
        case "local.egress_steer", "local.egress_prefetch", "local.egress_half_life":
            let before = settings.egressProtection ?? EgressProtection()
            var after = before
            switch key {
            case "local.egress_steer":
                guard let on else { finish(invalid); return }
                after.steer = on
            case "local.egress_prefetch":
                guard let count = Int(value), (0...512).contains(count) else { finish(invalid); return }
                after.prefetch = count
            default:
                guard let minutes = Int(value), (1...1440).contains(minutes) else { finish(invalid); return }
                after.halfLife = minutes
            }
            saveEgress(after, previous: before, finish: finish)
            return
        default:
            finish(invalid)
            return
        }

        if settings != oldSettings {
            guard ProfileStore.saveAppSettings(settings) else {
                finish(.failure("failed", ProfileStore.lastSaveFailure ?? "保存设置失败。"))
                return
            }
            applyChanges(from: oldSettings, to: settings)
        }
        notifyPreferencesChanged()
        finish(.success())
    }

    struct Hotkey: Codable {
        let code: UInt16
        let modifiers: UInt
        let characters: String
    }

    struct OnDemandSettingsValue: Codable {
        let enabled: Bool
        let rules: [OnDemandRule]
    }

    struct ServerListEdit: Codable {
        let entries: [ServerEntry]
        let selected: String
        var dismissed: [String] = []
    }

    private struct ShareServer: Decodable {
        let name: String
        let address: String
        let cisco_entry: String?
    }

    private static func validOnDemandRules(_ rules: [OnDemandRule]) -> Bool {
        Set(rules.map(\.id)).count == rules.count
            && rules.allSatisfy { !$0.name.isEmpty && OnDemandCore.validate($0).valid }
    }

    private struct DirectGroup: Decodable {
        let name: String
        let rules: [String]
    }

    private struct ProxyEdit<Value: Decodable>: Decodable {
        let name: String
        let value: Value
    }

    private struct ProxyEnabledByID: Decodable {
        let id: UUID
        let value: Bool
    }

    private struct ProxyOrder: Decodable {
        let ids: [UUID]
    }

    private struct ShareEgressRule: Decodable {
        let name: String
        let rules: [String]
        let exceptions: [String]?
        let countries: [String]
        let when_unverified: String?
        let dns: DNSOverride?
        let enabled: Bool?
    }

    private static func editProxies(_ key: String, value: String, settings: inout AppSettings) -> Bool {
        var routes = settings.proxyRoutes ?? []
        func index(_ name: String) -> Int? {
            let matches = routes.indices.filter { routes[$0].name == name }
            return matches.count == 1 ? matches.first : nil
        }
        func indexByID(_ id: UUID) -> Int? {
            let matches = routes.indices.filter { routes[$0].id == id }
            return matches.count == 1 ? matches.first : nil
        }
        switch key {
        case "proxy.cisco":
            guard let edit = decode(ProxyEdit<Bool>.self, value), let i = index(edit.name),
                  !edit.value || routes[i].kind.supportsViaCisco else { return false }
            routes[i].viaCisco = edit.value ? true : nil
        case "proxy.fallback":
            guard let edit = decode(ProxyEdit<String?>.self, value), let i = index(edit.name) else { return false }
            if let target = edit.value, !target.isEmpty {
                guard let j = index(target), j != i else { return false }
                routes[i].fallbackID = routes[j].id
            } else {
                routes[i].fallbackID = nil
            }
        case "proxy.rules", "proxy.exceptions":
            guard let edit = decode(ProxyEdit<[String]>.self, value), let i = index(edit.name),
                  let rules = normalizedRules(edit.value) else { return false }
            if key == "proxy.rules" { routes[i].sites = rules }
            else { routes[i].exceptions = rules.isEmpty ? nil : rules }
        case "proxy.dns":
            guard let edit = decode(ProxyEdit<DNSOverride?>.self, value), let i = index(edit.name),
                  validRouteDNS(edit.value) else { return false }
            routes[i].dns = edit.value
        case "local.proxy_enabled":
            let edit: (index: Int?, enabled: Bool)
            if let named = decode(ProxyEdit<Bool>.self, value) {
                edit = (index(named.name), named.value)
            } else if let byID = decode(ProxyEnabledByID.self, value) {
                edit = (indexByID(byID.id), byID.value)
            } else {
                return false
            }
            guard let i = edit.index,
                  !edit.enabled || (ProxyRoute.validHost(routes[i].host) && !routes[i].sites.isEmpty) else { return false }
            routes[i].enabled = edit.enabled
        case "local.proxy_order":
            let indices: [Int?]
            if let order = decode(ProxyOrder.self, value) {
                indices = order.ids.map(indexByID)
            } else if let names = decode([String].self, value) {
                indices = names.map(index)
            } else {
                return false
            }
            let order = indices.compactMap { $0 }
            guard indices.count == routes.count, order.count == indices.count,
                  Set(order).count == order.count else { return false }
            routes = order.map { routes[$0] }
        default: return false
        }
        settings.proxyRoutes = routes
        return true
    }

    private static func editEgressRules(_ text: String, before: EgressProtection) -> EgressProtection? {
        guard let rules = decode([ShareEgressRule].self, text), rules.count <= EgressRuleInput.groupLimit,
              Set(rules.map(\.name)).count == rules.count else { return nil }
        var after = before.rulesForEditing
        // Keep allocations disjoint from both the old and new lists.
        var reserved = after
        after.groups = []
        for rule in rules {
            guard !rule.name.isEmpty,
                  let sites = normalizedRules(rule.rules), !sites.isEmpty, sites.count <= EgressRuleInput.siteLimit,
                  let exceptions = normalizedRules(rule.exceptions ?? []), exceptions.count <= EgressRuleInput.siteLimit,
                  rule.countries.allSatisfy({ Locale.Region.isoRegions.contains(Locale.Region($0.uppercased())) }),
                  validRouteDNS(rule.dns) else { return nil }
            var group = before.groups.first { $0.name == rule.name } ?? EgressProtection.newGroup(in: reserved, name: rule.name)
            group.sites = sites
            group.exceptions = exceptions.isEmpty ? nil : exceptions
            group.expect = rule.countries.map { $0.uppercased() }
            group.dns = rule.dns
            group.enabled = rule.enabled ?? (before.enabled && group.enabled)
            if let value = rule.when_unverified {
                let raw = value == "when_wrong" ? "whenWrong" : value
                guard let fallback = EgressProtection.Unverified(rawValue: raw) else { return nil }
                group.unverified = fallback
            }
            reserved.groups.append(group)
            after.groups.append(group)
        }
        after.updateEnabledFromRules()
        return after.withoutExpandedMatches
    }

    private static func validRouteDNS(_ dns: DNSOverride?) -> Bool {
        dns.map { RouteDNSDraft.valid($0) && HelperInstaller.installedHelperMatchesBundle } ?? true
    }

    static func encodedSetting<T: Encodable>(_ value: T) -> String? {
        (try? JSONEncoder().encode(value)).map { String(decoding: $0, as: UTF8.self) }
    }

    static func uiConfig<T: Encodable>(_ key: String, _ value: T,
                                       completion: @escaping (Reply) -> Void = { _ in }) {
        guard let encoded = encodedSetting(value) else {
            completion(.failure("usage", "这个设置值无效。"))
            return
        }
        ui("config.set", ["key": key, "value": encoded], completion: completion)
    }

    static func decode<T: Decodable>(_ type: T.Type, _ text: String) -> T? {
        try? JSONDecoder().decode(type, from: Data(text.utf8))
    }

    private static func switchValue(_ text: String) -> Bool? {
        switch text.lowercased() {
        case "on", "true": return true
        case "off", "false": return false
        default: return nil
        }
    }

    private static func normalizedRules(_ lines: [String]) -> [String]? {
        var seen = Set<String>()
        var result: [String] = []
        for line in lines {
            guard let rule = ListRule.parse(line) else { return nil }
            if seen.insert(rule.text).inserted { result.append(rule.text) }
        }
        return result
    }

    private static func setTunnelDNS(_ key: String, value: String, finish: @escaping (Reply) -> Void) {
        var settings = ProfileStore.loadAppSettings()
        let invalid = Reply.failure("usage", "Cisco 的 DNS 或内网规则写法无效。")
        let next: TunnelDNSSettings?
        switch key {
        case "tunnel_dns.dns":
            if value == "null" {
                next = nil
            } else {
                guard let dns = decode(DNSOverride.self, value) else { finish(invalid); return }
                next = TunnelDNSSettings(dns: dns, rules: settings.tunnelDNS?.rules ?? [])
            }
        case "tunnel_dns.rules":
            guard let dns = settings.tunnelDNS?.dns, let rules = decode([String].self, value) else {
                finish(invalid)
                return
            }
            next = TunnelDNSSettings(dns: dns, rules: rules)
        default:
            if value == "null" { next = nil }
            else if let parsed = decode(TunnelDNSSettings.self, value) { next = parsed }
            else { finish(invalid); return }
        }
        guard next.map(RouteDNSDraft.valid) ?? true else { finish(invalid); return }
        guard next == nil || HelperInstaller.installedHelperMatchesBundle else {
            finish(.failure("failed", RouteDNSDraft.updateMessage))
            return
        }
        settings.tunnelDNS = next
        guard ProfileStore.saveAppSettings(settings) else {
            finish(.failure("failed", ProfileStore.lastSaveFailure ?? "保存设置失败。"))
            return
        }
        notifyPreferencesChanged()
        HelperClient.shared.pushDirectDomains { taken in
            if taken == true {
                finish(.success(["applied": true]))
            } else {
                finish(.failure("failed", "已保存。后台服务重新连接时生效。"))
            }
        }
    }

    static func applyChanges(from before: AppSettings, to after: AppSettings) {
        let client = HelperClient.shared
        if before.isDropProtectionOn != after.isDropProtectionOn { client.dropProtectionChanged() }
        if before.isApprovalCardOn != after.isApprovalCardOn { ApprovalPrompt.shared.settingsChanged() }
        if before.globalHotkeyEnabled != after.globalHotkeyEnabled
            || before.hotkeyKeyCode != after.hotkeyKeyCode || before.hotkeyModifiers != after.hotkeyModifiers {
            HotkeyManager.shared.apply(after)
        }
        if before.onDemandEnabled != after.onDemandEnabled || before.onDemandRules != after.onDemandRules {
            client.onDemandSettingsChanged()
        }
        if before.clientCertificate != after.clientCertificate {
            client.credentialsChanged(certificateChanged: true)
        }
        if before.directSites != after.directSites || before.directExceptions != after.directExceptions
            || before.directPaused != after.directPaused || before.proxiesPaused != after.proxiesPaused
            || before.proxyRoutes != after.proxyRoutes || before.tunnelDNS != after.tunnelDNS
            || before.autoLAN != after.autoLAN {
            applySplitSettings()
        }
    }

    static func egressSaveFailureMessage(retryHint: Bool = false) -> String {
        if HelperInstaller.installedHelperOutdated {
            return "后台服务还是旧版本，请先更新后台服务后再修改出口保护。"
        }
        return retryHint ? "出口保护没有改成，请在出口保护页重试。" : "出口保护没有改成。"
    }

    static func saveEgress(_ config: EgressProtection, previous: EgressProtection?,
                           finish: @escaping (Reply) -> Void) {
        HelperClient.shared.saveEgress(config, replacing: previous) { ok in
            if ok { notifyPreferencesChanged() }
            finish(ok ? .success() : .failure("failed", egressSaveFailureMessage()))
        }
    }

    static func importFromUI(_ text: String, choices: ConfigShare.Choices,
                             completion: @escaping (ConfigShare.Outcome) -> Void) {
        // The sheet can receive a proxy password from the user. Keep it in
        // this process for the existing Keychain write.
        ConfigShare.importNow(text, choices: choices) { outcome in
            NSLog("AlwaysConnect: action=config.import source=ui result=%@", outcome.undo == nil ? "failed" : "ok")
            notifyPreferencesChanged()
            if AppRole.isSettings { SettingsLink.shared.send("preferencesChanged") }
            completion(outcome)
        }
    }

    static func undoImportFromUI(_ undo: ConfigShare.Undo, completion: @escaping (Bool) -> Void) {
        ConfigShare.undo(undo) { ok in
            NSLog("AlwaysConnect: action=config.undo source=ui result=%@", ok ? "ok" : "failed")
            notifyPreferencesChanged()
            if AppRole.isSettings { SettingsLink.shared.send("preferencesChanged") }
            completion(ok)
        }
    }

    /// Whether this account, as typed, has a password in the keychain: the
    /// form may leave the field empty only then. Another user name is another
    /// account (§177). Asks for the entry's presence only, never the person.
    static func passwordStored(username: String, server: String) -> Bool {
        if let preview = HelperClient.previewCredentials { return preview }
        guard case .success(let user) = CredentialInput.sanitizeSingleLine(username, fieldLabel: "用户名"), !user.isEmpty else { return false }
        if KeychainStore.exists(server: KeychainStore.accountKey, username: user) { return true }
        // Older builds kept it per server.
        guard case .success(let place) = CredentialInput.sanitizeSingleLine(server, fieldLabel: "服务器地址"), !place.isEmpty else { return false }
        return KeychainStore.exists(server: place, username: user)
    }

    static func missingPassword(for username: String) -> String {
        let saved = ProfileStore.loadUsername() ?? ""
        return saved.isEmpty || saved == username ? "请填写密码" : "换了用户名，请同时填写密码"
    }

    static func saveCredentialsFromUI(server: String, group: String, username: String, password: String) -> Reply {
        // The credential form owns the Keychain write. This entry is
        // called in-process and has no JSON or command-line representation.
        let cleanServer: String
        switch CredentialInput.sanitizeSingleLine(server, fieldLabel: "服务器地址") {
        case .success(let v): cleanServer = v
        case .failure(let msg): return .failure("failed", msg)
        }
        let cleanGroup: String
        switch CredentialInput.sanitizeSingleLine(group, fieldLabel: "登录组") {
        case .success(let v): cleanGroup = v
        case .failure(let msg): return .failure("failed", msg)
        }
        let cleanUser: String
        switch CredentialInput.sanitizeSingleLine(username, fieldLabel: "用户名") {
        case .success(let v): cleanUser = v
        case .failure(let msg): return .failure("failed", msg)
        }
        let cleanPassword: String
        switch CredentialInput.sanitizePassword(password) {
        case .success(let v): cleanPassword = v
        case .failure(let msg): return .failure("failed", msg)
        }
        guard !cleanServer.isEmpty else {
            return .failure("failed", "请先添加并选择一台服务器")
        }
        guard !cleanUser.isEmpty else {
            return .failure("failed", "请填写用户名")
        }
        if cleanPassword.isEmpty && !passwordStored(username: cleanUser, server: cleanServer) {
            return .failure("failed", missingPassword(for: cleanUser))
        }
        let oldProfile = ProfileStore.loadProfile()
        let oldUser = ProfileStore.loadUsername() ?? ""
        let profileChanged = oldProfile.server != cleanServer || oldProfile.group != cleanGroup || oldUser != cleanUser
        if !profileChanged && cleanPassword.isEmpty {
            return .success()
        }
        let saved: Bool
        if cleanPassword.isEmpty {
            saved = true
        } else {
            saved = KeychainStore.save(server: KeychainStore.accountKey, username: cleanUser, password: cleanPassword)
        }
        guard saved else {
            NSLog("AlwaysConnect: action=credentials.save source=ui result=failed")
            return .failure("failed", "保存失败，请重试")
        }
        var profile = oldProfile
        profile.server = cleanServer
        profile.group = cleanGroup
        guard ProfileStore.saveProfile(profile) else {
            return .failure("failed", ProfileStore.lastSaveFailure ?? "保存设置失败。")
        }
        ProfileStore.saveUsername(cleanUser)
        NSLog("AlwaysConnect: action=credentials.save source=ui result=ok")
        notifyPreferencesChanged()
        if AppRole.isSettings { SettingsLink.shared.send("preferencesChanged") }
        HelperClient.shared.credentialsChanged()
        return .success()
    }

    static func importConfig(_ path: String, snapshot: Bool, replaceDNS: Bool, finish: @escaping (Reply) -> Void) {
        if snapshot {
            guard !replaceDNS else {
                finish(.failure("usage", "--replace-dns 适用于分享配置导入。"))
                return
            }
            restoreSnapshot(path, finish: finish)
            return
        }
        guard let data = ActionConfigFile.read(path, privateOnly: false),
              let text = String(data: data, encoding: .utf8),
              let preview = ConfigShare.preview(text, rejectUnknownFields: true) else {
            finish(.failure("failed", "读不到有效的分享配置。"))
            return
        }
        guard preview.ok else {
            finish(.failure("failed", preview.error ?? "读不到有效的分享配置。"))
            return
        }
        let links = Dictionary(uniqueKeysWithValues: preview.proxies.map { ($0.index, $0.complete ? $0.link : "") })
        var hasSecretLink = false
        for rawLink in links.values where !rawLink.isEmpty {
            guard let parsed = ConfigShare.parseLink(rawLink) else { continue }
            if let problem = parsed.problem {
                finish(.failure("usage", problem))
                return
            }
            if let l = parsed.link,
               l.password != nil || l.obfsPassword != nil || l.uuid != nil || (l.wsPath?.contains("?") == true) {
                hasSecretLink = true
            }
        }
        if preview.contains_secrets || hasSecretLink, ActionConfigFile.read(path, privateOnly: true) == nil {
            finish(.failure("failed", "含完整代理链接的配置文件必须是本人私有权限（chmod 600）。"))
            return
        }
        let tunnel = preview.tunnel_dns
        let importDNS = tunnel?.shouldImport(allowReplacement: replaceDNS) ?? false
        let preserveDNS = tunnel?.replaces == true && !replaceDNS
        let choices = ConfigShare.Choices(direct: true, proxies: true, egress: true, cisco: true,
                                          general: true, tunnelDNS: importDNS, links: links)
        ConfigShare.importNow(text, choices: choices) { outcome in
            notifyPreferencesChanged()
            if outcome.undo == nil || outcome.partial {
                finish(.failure("failed", outcome.line))
            } else {
                let message = preserveDNS ? outcome.line + " 已保留本机 Cisco 的 DNS。" : outcome.line
                finish(.success(["message": message, "tunnel_dns_preserved": preserveDNS]))
            }
        }
    }

    static func exportSnapshot(path: String) -> Reply {
        guard !HelperClient.shared.resettingNetwork else {
            return .failure("busy", "正在恢复网络，请等待恢复完成或取消系统密码框后再运行。")
        }
        let snapshot = ActionSnapshot()
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        guard let data = try? encoder.encode(snapshot), ActionConfigFile.create(path, data: data) else {
            return .failure("failed", "无法创建本机快照，请用不存在的文件路径。")
        }
        return .success(["path": path])
    }

    private static func restoreSnapshot(_ path: String, finish: @escaping (Reply) -> Void) {
        guard let data = ActionConfigFile.read(path, privateOnly: true),
              let snapshot = try? JSONDecoder().decode(ActionSnapshot.self, from: data),
              snapshot.version == 1 else {
            finish(.failure("failed", "读不到有效的本机快照。"))
            return
        }
        let client = HelperClient.shared
        guard !client.resettingNetwork else {
            finish(.failure("busy", "正在恢复网络。"))
            return
        }
        let beforeSettings = ProfileStore.loadAppSettings()
        let beforeProfile = ProfileStore.loadProfile()
        // A snapshot from before §124 may still name the retired connection method.
        var next = snapshot.settings.movedToOwnConnection().normalizingStoredRules()
        next.clientCertificate = beforeSettings.clientCertificate
        next.proxyRoutes = snapshot.settings.proxyRoutes?.map { route in
            var route = route
            let current = beforeSettings.proxyRoutes?.first { $0.id == route.id }
            route.username = current?.username
            route.passwordStamp = current?.passwordStamp
            route.obfsPasswordStamp = current?.obfsPasswordStamp
            route.uuidStamp = current?.uuidStamp
            route.wsPathStamp = current?.wsPathStamp
            return route
        }
        let beforeEgress = beforeSettings.egressProtection ?? EgressProtection()
        let afterEgress = next.egressProtection ?? EgressProtection()
        // The egress save validates activation against the current protection.
        // Refuse malformed snapshots before writing a piece of them.
        guard (!afterEgress.isActive || next.isDropProtectionOn),
              afterEgress.permitsActivation(comparedTo: beforeEgress),
              next.tunnelDNS.map(RouteDNSDraft.valid) ?? true else {
            finish(.failure("usage", "快照中的保护或 DNS 配置无效。"))
            return
        }
        do {
            let loginItem = SMAppService.mainApp
            if snapshot.loginItem && loginItem.status == .notRegistered { try loginItem.register() }
            if !snapshot.loginItem && (loginItem.status == .enabled || loginItem.status == .requiresApproval) {
                try loginItem.unregister()
            }
        } catch {
            finish(.failure("failed", "无法恢复系统登录项。"))
            return
        }
        let nextProfile = snapshot.profile
        let moveConnection = beforeProfile.server != nextProfile.server || beforeProfile.group != nextProfile.group
        let active = client.switchIsOn
        // Keep the active target recorded until HelperClient switches servers.
        var profile = nextProfile
        if moveConnection { profile.server = beforeProfile.server }
        guard ProfileStore.saveProfile(profile) else {
            finish(.failure("failed", ProfileStore.lastSaveFailure ?? "保存设置失败。"))
            return
        }
        let writeEgressNow = beforeEgress == afterEgress
        guard ProfileStore.saveAppSettings(next, updatingEgress: writeEgressNow) else {
            finish(.failure("failed", ProfileStore.lastSaveFailure ?? "保存设置失败。"))
            return
        }
        client.willRollBack(to: nextProfile.server, onDemand: next.onDemandEnabled == true)
        applyChanges(from: beforeSettings, to: next)
        func complete(_ reply: Reply) {
            notifyPreferencesChanged()
            finish(reply)
        }
        if moveConnection {
            if beforeProfile.server != nextProfile.server {
                client.switchServer(to: nextProfile.server)
            } else if active {
                client.disconnect { _ in _ = client.connectWithStoredCredentials() }
            }
        }
        if writeEgressNow { complete(.success()); return }
        client.restoreEgress(next.egressProtection, replacing: beforeEgress) { ok in
            complete(ok ? .success() : .failure("failed", egressSaveFailureMessage()))
        }
    }
}

/// Only non-secret configuration. Configuration files for sharing are a
/// different format; a local snapshot retains lists, order and paused state.
private struct ActionSnapshot: Codable {
    var version = 1
    var profile = ProfileStore.loadProfile()
    var settings = ProfileStore.loadAppSettings()
    var loginItem = SMAppService.mainApp.status == .enabled || SMAppService.mainApp.status == .requiresApproval

    init() {
        settings.clientCertificate = nil
        settings.proxyRoutes = settings.proxyRoutes?.map { route in
            var route = route
            route.username = nil
            route.passwordStamp = nil
            route.obfsPasswordStamp = nil
            route.uuidStamp = nil
            route.wsPathStamp = nil
            return route
        }
    }
}

private enum ActionConfigFile {
    private static let limit = 8 * 1024 * 1024

    static func read(_ path: String, privateOnly: Bool) -> Data? {
        guard path.hasPrefix("/"), !path.utf8.contains(0) else { return nil }
        let fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
        guard fd >= 0 else { return nil }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? handle.close() }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG,
              info.st_size <= limit, !privateOnly || (info.st_uid == getuid() && info.st_mode & 0o777 == 0o600)
        else { return nil }
        var data = Data()
        do {
            while data.count <= limit {
                guard let chunk = try handle.read(upToCount: min(64 * 1024, limit + 1 - data.count)), !chunk.isEmpty else {
                    return data
                }
                data.append(chunk)
            }
        } catch {
            return nil
        }
        return nil
    }

    static func create(_ path: String, data: Data) -> Bool {
        guard path.hasPrefix("/"), !path.utf8.contains(0), data.count <= limit else { return false }
        let fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { return false }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? handle.close() }
        guard fchmod(fd, 0o600) == 0 else { unlink(path); return false }
        do {
            try handle.write(contentsOf: data)
            try handle.synchronize()
            return true
        } catch {
            unlink(path)
            return false
        }
    }
}
