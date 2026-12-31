import Foundation

/// Non-secret persistence in the App Groups container (shared with the
/// extensions): profile, rules, and the username. Secrets NEVER go
/// here — the password lives in the Keychain (KeychainStore) and
/// reaches the provider via providerConfiguration.
enum ProfileStore {
    private static let suite = AppGroups.suiteName
    private static let profileKey = AppGroups.profileKey
    private static let profileBackupKey = AppGroups.profileBackupKey
    private static let rulesKey = AppGroups.rulesKey
    private static let usernameKey = AppGroups.usernameKey
    private static let appSettingsBackupKey = AppGroups.appSettingsBackupKey

    /// Test seam: write the raw settings backup file here instead of the user's Library.
    static var backupFileURLOverride: URL?
    /// Posted whenever unreadable-settings recovery or save-failure status changes.
    static let settingsStateChanged = Notification.Name("AlwaysConnectSettingsStateChanged")
    static let backupFailedMessage = "原始设置备份失败，为防止丢失已取消保存（请检查磁盘空间）"
    private static var lastSaveFailureState: (raw: Data, message: String)?
    static var lastSaveFailure: String? { lastSaveFailureState?.message }

    private static var defaults: UserDefaults? {
        UserDefaults(suiteName: suite)
    }

    private static var settingsBackupFileURL: URL? {
        if let override = backupFileURLOverride { return override }
        guard suite == "group.com.alwaysconnect.app" else { return nil }
        return FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first?
            .appendingPathComponent("AlwaysConnect", isDirectory: true)
            .appendingPathComponent("settings-backup.json")
    }

    private static var profileBackupFileURL: URL? {
        settingsBackupFileURL?.deletingLastPathComponent().appendingPathComponent("profile-backup.json")
    }

    /// Writes `raw` atomically with mode 0600 (never world-readable).
    private static func writePrivateBackupFile(_ raw: Data, to url: URL) -> Bool {
        let fm = FileManager.default
        if let existing = try? Data(contentsOf: url), existing == raw,
           let attrs = try? fm.attributesOfItem(atPath: url.path),
           let perms = attrs[.posixPermissions] as? NSNumber,
           (perms.intValue & 0o777) == 0o600 {
            return true
        }
        let dir = url.deletingLastPathComponent()
        do {
            try fm.createDirectory(at: dir, withIntermediateDirectories: true,
                                   attributes: [.posixPermissions: 0o700])
        } catch {
            return false
        }
        let tmp = dir.appendingPathComponent(".\(url.lastPathComponent).\(UUID().uuidString)")
        let fd = Darwin.open(tmp.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
        guard fd >= 0 else { return false }
        var ok = Darwin.fchmod(fd, 0o600) == 0
        if ok {
            raw.withUnsafeBytes { buf in
                guard let base = buf.baseAddress else { return }
                var written = 0
                while written < buf.count {
                    let n = Darwin.write(fd, base.advanced(by: written), buf.count - written)
                    if n < 0 {
                        if errno == EINTR { continue }
                        ok = false
                        break
                    }
                    if n == 0 { ok = false; break }
                    written += n
                }
            }
        }
        if Darwin.close(fd) != 0 { ok = false }
        guard ok else {
            _ = Darwin.unlink(tmp.path)
            return false
        }
        guard Darwin.rename(tmp.path, url.path) == 0 else {
            _ = Darwin.unlink(tmp.path)
            return false
        }
        return (try? Data(contentsOf: url)) == raw
    }

    static func syncPreferences() { defaults?.synchronize() }

    private static func isStoredProfileUnreadable() -> Data? {
        guard let data = defaults?.data(forKey: profileKey) else { return nil }
        if (try? JSONDecoder().decode(Profile.self, from: data)) != nil { return nil }
        return data
    }

    @discardableResult
    private static func preserveUnreadableProfile(_ raw: Data) -> Bool {
        guard let defaults else { return false }
        if defaults.data(forKey: profileBackupKey) != raw {
            defaults.set(raw, forKey: profileBackupKey)
            defaults.synchronize()
        }
        guard defaults.data(forKey: profileBackupKey) == raw else { return false }
        if let url = profileBackupFileURL, !writePrivateBackupFile(raw, to: url) {
            return false
        }
        return true
    }

    static func loadProfile() -> Profile {
        guard let data = defaults?.data(forKey: profileKey) else {
            return Profile()
        }
        if let profile = try? JSONDecoder().decode(Profile.self, from: data) {
            return profile
        }
        _ = preserveUnreadableProfile(data)
        return Profile()
    }

    /// The user's server list (DESIGN.md §21.13), always containing the
    /// selected server. An empty list is filled from the Mac's Cisco
    /// profiles first (§三十八); the full sync runs at launch and when
    /// the list is shown, not on every read.
    static func loadServers() -> [ServerEntry] {
        let profile = loadProfile()
        let selectedListed = profile.servers.contains { $0.target == profile.server }
        if profile.servers.isEmpty || (!profile.server.isEmpty && !selectedListed) {
            syncWithCisco()
            return loadProfile().servers
        }
        return profile.servers
    }

    /// What one sync with Cisco did (names as the list shows them).
    struct CiscoSync: Codable {
        var added: [String]
        var updated: [String]
        var detached: [String]
        /// Entries in Cisco's profiles; 0 = Cisco not readable or empty.
        var found: Int
        /// Cisco's last-used server as the list names it ("" = none).
        var last_used: String
        var changed: Bool
    }

    private struct SyncServer: Codable {
        var id: String
        var name: String
        var address: String
        var cisco_name: String?
    }

    private struct SyncRequest: Encodable {
        var servers: [SyncServer]
        var selected: String
        var dismissed: [String]
        var force: Bool
        var profile_dirs: [String]
        var preference_files: [String]
    }

    private struct SyncAnswer: Decodable {
        var servers: [SyncServer]
        var selected: String
        var dismissed: [String]
        var added: [String]
        var updated: [String]
        var detached: [String]
        var found: Int
        var last_used: String
        var changed: Bool
    }

    /// Bring the server list in step with the Mac's Cisco profiles
    /// (DESIGN.md §三十八; the merge is the Rust core's,
    /// core/src/cisco_import.rs): new entries added, changed addresses
    /// followed, entries gone from Cisco kept as plain ones, Cisco's last
    /// server selected when nothing is. `force` (the "从 Cisco 重新导入"
    /// button) also brings back entries the user removed. Cisco's files
    /// are only read. nil = the core gave no answer.
    @discardableResult
    static func syncWithCisco(force: Bool = false) -> CiscoSync? {
        if !force, let raw = isStoredProfileUnreadable() {
            _ = preserveUnreadableProfile(raw)
            return nil
        }
        var profile = loadProfile()
        let request = SyncRequest(
            servers: profile.servers.map {
                SyncServer(id: $0.id.uuidString, name: $0.name, address: $0.address, cisco_name: $0.ciscoName)
            },
            selected: profile.server,
            dismissed: profile.dismissedCisco,
            force: force,
            profile_dirs: CiscoProfiles.directories,
            preference_files: CiscoProfiles.preferenceFiles)
        guard let answer: SyncAnswer = CiscoProfiles.callJSON(ac_cisco_sync, request) else { return nil }
        let servers = answer.servers.map {
            ServerEntry(id: UUID(uuidString: $0.id) ?? UUID(), name: $0.name,
                        address: $0.address, ciscoName: $0.cisco_name)
        }
        if servers != profile.servers || answer.selected != profile.server
            || answer.dismissed != profile.dismissedCisco {
            profile.servers = servers
            profile.server = answer.selected
            profile.dismissedCisco = answer.dismissed
            saveProfile(profile)
        }
        return CiscoSync(added: answer.added, updated: answer.updated, detached: answer.detached,
                         found: answer.found, last_used: answer.last_used, changed: answer.changed)
    }

    /// The user removed a server, or turned a Cisco entry into a plain
    /// one: the automatic sync must not bring the Cisco entry back.
    static func dismissCisco(_ keys: [String]) {
        var profile = loadProfile()
        for key in keys where !key.isEmpty && !profile.dismissedCisco.contains(key) {
            profile.dismissedCisco.append(key)
        }
        saveProfile(profile)
    }

    static func saveServers(_ servers: [ServerEntry], selected: String? = nil) {
        var profile = loadProfile()
        profile.servers = servers
        if let selected {
            profile.server = selected
        } else if !servers.contains(where: { $0.target == profile.server }) {
            profile.server = servers.first?.target ?? ""
        }
        saveProfile(profile)
    }

    /// Display name of the selected server.
    static func selectedServerName() -> String {
        let profile = loadProfile()
        return loadServers().first { $0.target == profile.server }?.name ?? profile.server
    }

    @discardableResult
    static func saveProfile(_ profile: Profile) -> Bool {
        if let raw = isStoredProfileUnreadable() {
            guard preserveUnreadableProfile(raw) else {
                lastSaveFailureState = (raw, backupFailedMessage)
                NotificationCenter.default.post(name: settingsStateChanged, object: nil)
                return false
            }
        }
        guard let defaults, let data = try? JSONEncoder().encode(profile) else { return false }
        defaults.set(data, forKey: profileKey)
        lastSaveFailureState = nil
        NotificationCenter.default.post(name: settingsStateChanged, object: nil)
        return true
    }

    static func loadRules() -> [Rule] {
        guard let data = defaults?.data(forKey: rulesKey),
              let rules = try? JSONDecoder().decode([Rule].self, from: data) else {
            return []
        }
        return rules
    }

    static func saveRules(_ rules: [Rule]) {
        if let data = try? JSONEncoder().encode(rules) {
            defaults?.set(data, forKey: rulesKey)
        }
    }

    /// The username is not secret; only the password is.
    static func loadUsername() -> String? {
        defaults?.string(forKey: usernameKey)
    }

    static func saveUsername(_ username: String) {
        defaults?.set(username, forKey: usernameKey)
    }

    /// Last login ended with refused credentials: block non-manual reconnects
    /// across launches until credentials change or the user connects manually (§136.3).
    private static let authRefusedKey = "AlwaysConnectAuthRefused"

    static func loadAuthRefused() -> Bool {
        defaults?.bool(forKey: authRefusedKey) ?? false
    }

    static func saveAuthRefused(_ refused: Bool) {
        defaults?.set(refused, forKey: authRefusedKey)
    }

    // MARK: - App settings (menu-bar app preferences, not tunnel config)

    private static let appSettingsKey = AppGroups.appSettingsKey

    struct AppSettingsLoad {
        var settings: AppSettings
        var unreadable: Bool
        var salvagedAny: Bool
    }

    private static func decodeValue<T: Decodable>(_ type: T.Type, from raw: Any) -> T? {
        guard JSONSerialization.isValidJSONObject([raw]),
              let data = try? JSONSerialization.data(withJSONObject: [raw]),
              let array = try? JSONDecoder().decode([T].self, from: data) else { return nil }
        return array.first
    }

    private static func salvageDNSOverride(_ raw: Any) -> DNSOverride? {
        if let strict = decodeValue(DNSOverride.self, from: raw) { return strict }
        guard var dict = raw as? [String: Any] else { return nil }
        dict.removeValue(forKey: "fallback")
        return decodeValue(DNSOverride.self, from: dict)
    }

    private static func salvageTunnelDNS(_ raw: Any) -> TunnelDNSSettings? {
        if let strict = decodeValue(TunnelDNSSettings.self, from: raw) { return strict }
        guard let dict = raw as? [String: Any],
              let rawDNS = dict["dns"],
              let dns = salvageDNSOverride(rawDNS) else { return nil }
        let rules = (dict["rules"] as? [String]) ?? []
        return TunnelDNSSettings(dns: dns, rules: rules)
    }

    private static func salvageProxyRoutes(_ raw: Any) -> [ProxyRoute]? {
        if let strict = decodeValue([ProxyRoute].self, from: raw) { return strict }
        guard let items = raw as? [Any] else { return nil }
        var kept: [ProxyRoute] = []
        for item in items {
            if let route = decodeValue(ProxyRoute.self, from: item) {
                kept.append(route)
            } else if var dict = item as? [String: Any], let rawDNS = dict["dns"] {
                let salvagedDNS = salvageDNSOverride(rawDNS)
                dict.removeValue(forKey: "dns")
                if var route = decodeValue(ProxyRoute.self, from: dict) {
                    route.dns = salvagedDNS
                    kept.append(route)
                }
            }
        }
        return kept.isEmpty ? nil : kept
    }

    private static func salvageEgressProtection(_ raw: Any) -> EgressProtection? {
        if let strict = decodeValue(EgressProtection.self, from: raw) { return strict }
        guard let dict = raw as? [String: Any] else { return nil }
        var egress = EgressProtection()
        var salvaged = false
        if let v = dict["enabled"] as? Bool { egress.enabled = v; salvaged = true }
        if let v = dict["prefetch"] as? Int { egress.prefetch = v; salvaged = true }
        if let v = dict["steer"] as? Bool { egress.steer = v; salvaged = true }
        if let v = dict["halfLife"] as? Int { egress.halfLife = v; salvaged = true }
        if let rawGroups = dict["groups"] as? [Any] {
            var groups: [EgressProtection.Group] = []
            for item in rawGroups {
                if let g = decodeValue(EgressProtection.Group.self, from: item) {
                    groups.append(g)
                } else if var gd = item as? [String: Any] {
                    // Fail closed when an unknown `unverified` mode cannot be decoded.
                    if let rawUnverified = gd["unverified"] as? String,
                       EgressProtection.Unverified(rawValue: rawUnverified) == nil {
                        gd["unverified"] = EgressProtection.Unverified.block.rawValue
                    }
                    let salvagedDNS = gd["dns"].flatMap { salvageDNSOverride($0) }
                    if gd["dns"] != nil && decodeValue(DNSOverride.self, from: gd["dns"]!) == nil {
                        gd.removeValue(forKey: "dns")
                    }
                    if var g = decodeValue(EgressProtection.Group.self, from: gd) {
                        if g.dns == nil { g.dns = salvagedDNS }
                        groups.append(g)
                    }
                }
            }
            if !groups.isEmpty { egress.groups = groups; salvaged = true }
        }
        return salvaged ? egress : nil
    }

    /// Decodes `AppSettings`, falling back to per-field salvage when any entry
    /// is unreadable (e.g. an unknown enum value from a newer version, §139 F-29).
    static func decodeAppSettings(from data: Data) -> AppSettingsLoad {
        if let strict = try? JSONDecoder().decode(AppSettings.self, from: data) {
            return AppSettingsLoad(settings: strict.normalizingStoredRules(), unreadable: false, salvagedAny: false)
        }
        guard let dict = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
            return AppSettingsLoad(settings: AppSettings(), unreadable: true, salvagedAny: false)
        }
        var s = AppSettings()
        var salvaged = 0
        func take<T: Decodable>(_ key: String, _ type: T.Type, _ assign: (T) -> Void) {
            guard let raw = dict[key], let value = decodeValue(type, from: raw) else { return }
            assign(value)
            salvaged += 1
        }
        take("notificationAggregation", Bool.self) { s.notificationAggregation = $0 }
        take("globalHotkeyEnabled", Bool.self) { s.globalHotkeyEnabled = $0 }
        take("hotkeyKeyCode", UInt16.self) { s.hotkeyKeyCode = $0 }
        take("hotkeyModifiers", UInt.self) { s.hotkeyModifiers = $0 }
        take("hotkeyCharacters", String.self) { s.hotkeyCharacters = $0 }
        take("dropProtection", Bool.self) { s.dropProtection = $0 }
        take("connectionMode", String.self) { s.connectionMode = $0 }
        take("clientCertificate", String.self) { s.clientCertificate = $0 }
        take("directGroups", [String].self) { s.directGroups = $0 }
        take("directCustom", [String].self) { s.directCustom = $0 }
        take("directExceptions", [String].self) { s.directExceptions = $0 }
        take("autoLAN", Bool.self) { s.autoLAN = $0 }
        take("networksMigrated", Bool.self) { s.networksMigrated = $0 }
        take("presetsDropped", Bool.self) { s.presetsDropped = $0 }
        take("approvalCard", Bool.self) { s.approvalCard = $0 }
        take("onDemandEnabled", Bool.self) { s.onDemandEnabled = $0 }
        take("directPaused", Bool.self) { s.directPaused = $0 }
        take("proxiesPaused", Bool.self) { s.proxiesPaused = $0 }
        take("egressPausedRules", [UInt32].self) { s.egressPausedRules = $0 }
        take("siteListsAutoUpdate", Bool.self) { s.siteListsAutoUpdate = $0 }
        take("wizardCompleted", Bool.self) { s.wizardCompleted = $0 }
        if let raw = dict["directSites"] {
            if let sites = decodeValue([DirectSite].self, from: raw) {
                s.directSites = sites; salvaged += 1
            } else if let items = raw as? [Any] {
                let kept = items.compactMap { decodeValue(DirectSite.self, from: $0) }
                if !kept.isEmpty { s.directSites = kept; salvaged += 1 }
            }
        }
        if let raw = dict["onDemandRules"] {
            if let rules = decodeValue([OnDemandRule].self, from: raw) {
                s.onDemandRules = rules; salvaged += 1
            } else if let items = raw as? [Any] {
                let kept = items.compactMap { decodeValue(OnDemandRule.self, from: $0) }
                if !kept.isEmpty { s.onDemandRules = kept; salvaged += 1 }
            }
        }
        if let raw = dict["proxyRoutes"], let routes = salvageProxyRoutes(raw) {
            s.proxyRoutes = routes; salvaged += 1
        }
        if let raw = dict["tunnelDNS"], let tdns = salvageTunnelDNS(raw) {
            s.tunnelDNS = tdns; salvaged += 1
        }
        if let raw = dict["egressProtection"], let egress = salvageEgressProtection(raw) {
            s.egressProtection = egress; salvaged += 1
        }
        return AppSettingsLoad(settings: s.normalizingStoredRules(), unreadable: true, salvagedAny: salvaged > 0)
    }

    @discardableResult
    private static func preserveUnreadableAppSettings(_ raw: Data) -> Bool {
        guard let defaults else { return false }
        if defaults.data(forKey: appSettingsBackupKey) != raw {
            defaults.set(raw, forKey: appSettingsBackupKey)
            defaults.synchronize()
        }
        guard defaults.data(forKey: appSettingsBackupKey) == raw else { return false }
        if let url = settingsBackupFileURL, !writePrivateBackupFile(raw, to: url) {
            return false
        }
        return true
    }

    static func loadAppSettingsWithStatus() -> AppSettingsLoad {
        guard let data = defaults?.data(forKey: appSettingsKey) else {
            return AppSettingsLoad(settings: AppSettings(), unreadable: false, salvagedAny: false)
        }
        let loaded = decodeAppSettings(from: data)
        if loaded.unreadable {
            _ = preserveUnreadableAppSettings(data)
        }
        return loaded
    }

    static var unreadableSettingsNotice: String? {
        if let failure = lastSaveFailureState {
            let currentApp = defaults?.data(forKey: appSettingsKey)
            let currentProfile = defaults?.data(forKey: profileKey)
            if currentApp == failure.raw || currentProfile == failure.raw {
                return failure.message
            }
            lastSaveFailureState = nil
        }
        let loaded = loadAppSettingsWithStatus()
        guard loaded.unreadable else { return nil }
        if loaded.salvagedAny {
            return "部分设置无法读取，已将原始设置原样备份，未覆盖原设置；其余设置已尽量保留。如果刚退回旧版本，请换回新版本。"
        }
        return "设置内容损坏无法读取，已将原始数据原样备份，未用默认值覆盖。"
    }

    static func loadAppSettings() -> AppSettings {
        loadAppSettingsWithStatus().settings
    }

    /// One-time (§26.13): the Network page's networks join the list;
    /// the shipped 192.168.0.0/16 default is dropped (the local network
    /// is now detected). Old groups become entries as in §26.12.
    static func migrateSplitList() {
        let loaded = loadAppSettingsWithStatus()
        guard !loaded.unreadable else { return }
        var settings = loaded.settings
        if settings.presetsDropped != true {
            // §26.15: the old ready-made groups are not carried over.
            settings.directGroups = nil
            settings.presetsDropped = true
            saveAppSettings(settings)
        }
        guard settings.networksMigrated != true else { return }
        var sites = DirectSites.sites(settings)
        for network in loadProfile().allowNetworks where network != "192.168.0.0/16" {
            if !sites.contains(where: { $0.domains == [network] }) {
                sites.append(DirectSite(name: network, domains: [network]))
            }
        }
        settings.directSites = sites
        settings.directGroups = nil
        settings.directCustom = nil
        settings.networksMigrated = true
        saveAppSettings(settings)
    }

    /// Set once for people whose last version logged in through Cisco
    /// Secure Client, until they close the panel's note (§124).
    static let connectionMovedNoteKey = "AlwaysConnectConnectionMovedNote"

    /// Boot session UUID for which the one-shot pre-protection residual-flow
    /// notification has already been posted (§163).
    static let preProtectionNotifiedBootKey = "AlwaysConnectPreProtectionNotifiedBoot"

    static func consumePreProtectionNotification(bootSession: String) -> Bool {
        let token = bootSession.isEmpty ? "current-run" : bootSession
        if UserDefaults.standard.string(forKey: preProtectionNotifiedBootKey) == token {
            return false
        }
        UserDefaults.standard.set(token, forKey: preProtectionNotifiedBootKey)
        return true
    }

    /// Every launch of the App: settings from the retired connection method
    /// become the App's own connection (§124). True when somebody who had
    /// been connecting the old way has to be told.
    static func retireCiscoConnection(clientPresent: Bool = CiscoProfiles.isPresent) -> Bool {
        let loaded = loadAppSettingsWithStatus()
        guard !loaded.unreadable else { return false }
        let settings = loaded.settings
        let moved = settings.movedToOwnConnection()
        guard moved != settings else { return false }
        saveAppSettings(moved)
        guard clientPresent, loadUsername()?.isEmpty == false else { return false }
        UserDefaults.standard.set(true, forKey: connectionMovedNoteKey)
        return true
    }

    @discardableResult
    static func saveAppSettings(_ settings: AppSettings, updatingEgress: Bool = false) -> Bool {
        var settings = settings
        if let raw = defaults?.data(forKey: appSettingsKey) {
            let loaded = decodeAppSettings(from: raw)
            if loaded.unreadable {
                guard preserveUnreadableAppSettings(raw) else {
                    lastSaveFailureState = (raw, backupFailedMessage)
                    NotificationCenter.default.post(name: settingsStateChanged, object: nil)
                    return false
                }
            }
            if !updatingEgress { settings.egressProtection = loaded.settings.egressProtection }
        } else if !updatingEgress {
            settings.egressProtection = nil
        }
        guard let defaults, let data = try? JSONEncoder().encode(settings) else { return false }
        defaults.set(data, forKey: appSettingsKey)
        lastSaveFailureState = nil
        NotificationCenter.default.post(name: settingsStateChanged, object: nil)
        return true
    }

    // MARK: - Drop history (for the panel's history line and Diagnostics)

    private static let dropHistoryKey = AppGroups.dropHistoryKey

    /// How many drops are kept (DESIGN.md §21.21, §21.22). One number for the
    /// store, the in-memory list and the Diagnostics page, which shows
    /// every kept drop and states this limit; older drops are dropped.
    /// A display log, not an audit trail.
    static let dropHistoryLimit = 10

    static func loadDropHistory() -> [DropRecord] {
        guard let data = defaults?.data(forKey: dropHistoryKey),
              let history = try? JSONDecoder().decode([DropRecord].self, from: data) else {
            return []
        }
        return trimmedDropHistory(history)
    }

    static func saveDropHistory(_ history: [DropRecord]) {
        if let data = try? JSONEncoder().encode(trimmedDropHistory(history)) {
            defaults?.set(data, forKey: dropHistoryKey)
        }
    }

    static func trimmedDropHistory(_ history: [DropRecord]) -> [DropRecord] {
        Array(history.suffix(dropHistoryLimit))
    }
}

/// Menu-bar app preferences. These are App-local and never travel to
/// the Helper; the tunnel profile lives in Profile.
struct AppSettings: Codable, Equatable {
    /// Notification aggregation (UI-DESIGN.md §一.5): on = drop/restore
    /// notifications are posted; off = only action-required approval
    /// notifications are posted.
    var notificationAggregation: Bool = true
    /// Global hotkey enabled (default off, UI-DESIGN.md §五通用页).
    var globalHotkeyEnabled: Bool = false
    /// Stored hotkey: macOS key code + Carbon modifier flags, as set by
    /// the General page's recorder. Nil = no hotkey recorded.
    var hotkeyKeyCode: UInt16?
    var hotkeyModifiers: UInt?
    /// Characters of the recorded key (for display, e.g. "V"), captured
    /// alongside the key code at record time.
    var hotkeyCharacters: String?
    /// Drop protection (DESIGN.md §21.6): block the network while the
    /// VPN is down until it is back or the user disconnects. Optional
    /// so settings saved before it decode; nil means on (the default).
    var dropProtection: Bool?
    /// Superseded (§124): up to 0.7.23, nil or "cisco" logged in through
    /// Cisco Secure Client. Read once by movedToOwnConnection, which leaves
    /// "own" so that an older version put back keeps connecting the same way.
    var connectionMode: String?
    /// The keychain certificate to present. nil = the
    /// only client certificate when there is exactly one, else none;
    /// "none" = never; otherwise that certificate's SHA-256.
    var clientCertificate: String?
    /// The domain split (DESIGN.md §26.5): the ready-made
    /// groups switched on (DirectSites ids) and the user's own names.
    /// Superseded by directSites (§26.12); read once to migrate.
    var directGroups: [String]?
    var directCustom: [String]?
    /// The user's list of sites that skip the VPN (§26.12), in their
    /// order. Nil until migrated from directGroups/directCustom.
    var directSites: [DirectSite]?
    /// Exceptions to the user's split-direct list, absent in older settings.
    var directExceptions: [String]?
    /// "本地局域网直连" (§26.13): the Mac's own networks always allowed,
    /// detected, not a fixed 192.168. Nil = on.
    var autoLAN: Bool?
    /// Set once the Network page's networks were moved into the list.
    var networksMigrated: Bool?
    /// Set once entries made from the old ready-made groups were removed.
    var presetsDropped: Bool?
    /// The approval card at the top of the screen while a login waits
    /// on the phone (DESIGN.md §29). Nil = on.
    var approvalCard: Bool?

    /// Nil preserves defaults when decoding settings written by older versions.
    var onDemandEnabled: Bool?
    var onDemandRules: [OnDemandRule]?
    var egressProtection: EgressProtection?
    var tunnelDNS: TunnelDNSSettings?
    /// Sites that go through the user's SOCKS5 / HTTP proxies (DESIGN.md
    /// §69), in order. Nil in settings from before proxies.
    var proxyRoutes: [ProxyRoute]?
    /// The panel's 分流直连 switch off: the 不走 VPN list rests (its rules
    /// kept), those sites go through the VPN (§69.9). Nil = on.
    var directPaused: Bool?
    /// The panel's 分流代理 switch off: every proxy rests, its rules kept
    /// (§69.8). Nil = on.
    var proxiesPaused: Bool?
    /// The panel's 出口保护 switch turned these protections off; turning
    /// it on again restores them (§69.8).
    var egressPausedRules: [UInt32]?
    /// Keep the site lists (geosite:) current from their publisher
    /// (DESIGN.md §66.30). Nil = on.
    var siteListsAutoUpdate: Bool?
    /// Whether the first-run setup wizard has been completed (including
    /// skipping Cisco credentials for proxy-only use, DESIGN.md §119).
    /// Nil in older settings; existing users with a saved username never
    /// see the wizard again.
    var wizardCompleted: Bool?

    init() {}

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        notificationAggregation = try c.decodeIfPresent(Bool.self, forKey: .notificationAggregation) ?? true
        globalHotkeyEnabled = try c.decodeIfPresent(Bool.self, forKey: .globalHotkeyEnabled) ?? false
        hotkeyKeyCode = try c.decodeIfPresent(UInt16.self, forKey: .hotkeyKeyCode)
        hotkeyModifiers = try c.decodeIfPresent(UInt.self, forKey: .hotkeyModifiers)
        hotkeyCharacters = try c.decodeIfPresent(String.self, forKey: .hotkeyCharacters)
        dropProtection = try c.decodeIfPresent(Bool.self, forKey: .dropProtection)
        connectionMode = try c.decodeIfPresent(String.self, forKey: .connectionMode)
        clientCertificate = try c.decodeIfPresent(String.self, forKey: .clientCertificate)
        directGroups = try c.decodeIfPresent([String].self, forKey: .directGroups)
        directCustom = try c.decodeIfPresent([String].self, forKey: .directCustom)
        directSites = try c.decodeIfPresent([DirectSite].self, forKey: .directSites)
        directExceptions = try c.decodeIfPresent([String].self, forKey: .directExceptions)
        autoLAN = try c.decodeIfPresent(Bool.self, forKey: .autoLAN)
        networksMigrated = try c.decodeIfPresent(Bool.self, forKey: .networksMigrated)
        presetsDropped = try c.decodeIfPresent(Bool.self, forKey: .presetsDropped)
        approvalCard = try c.decodeIfPresent(Bool.self, forKey: .approvalCard)
        onDemandEnabled = try c.decodeIfPresent(Bool.self, forKey: .onDemandEnabled)
        onDemandRules = try c.decodeIfPresent([OnDemandRule].self, forKey: .onDemandRules)
        egressProtection = try c.decodeIfPresent(EgressProtection.self, forKey: .egressProtection)
        tunnelDNS = try c.decodeIfPresent(TunnelDNSSettings.self, forKey: .tunnelDNS)
        proxyRoutes = try c.decodeIfPresent([ProxyRoute].self, forKey: .proxyRoutes)
        directPaused = try c.decodeIfPresent(Bool.self, forKey: .directPaused)
        proxiesPaused = try c.decodeIfPresent(Bool.self, forKey: .proxiesPaused)
        egressPausedRules = try c.decodeIfPresent([UInt32].self, forKey: .egressPausedRules)
        siteListsAutoUpdate = try c.decodeIfPresent(Bool.self, forKey: .siteListsAutoUpdate)
        wizardCompleted = try c.decodeIfPresent(Bool.self, forKey: .wizardCompleted)
    }

    var isSiteListsAutoUpdateOn: Bool { siteListsAutoUpdate ?? true }
    var isDropProtectionOn: Bool { dropProtection ?? true }
    var isApprovalCardOn: Bool { approvalCard ?? true }
    var isWizardCompleted: Bool { wizardCompleted == true }

    /// §124. The direct list did not apply under the retired connection
    /// method: it stays paused, so an update never sends sites around the
    /// VPN on its own. An empty list has nothing to pause.
    func movedToOwnConnection() -> AppSettings {
        guard connectionMode != "own" else { return self }
        var next = self
        next.connectionMode = "own"
        if !DirectSites.sites(self).isEmpty { next.directPaused = true }
        return next
    }

    /// Normalizes all persisted domain rules to Unicode NFC on load (§146.8) so
    /// legacy NFD entries match browser/DNS Punycode consistently.
    func normalizingStoredRules() -> AppSettings {
        var next = self
        next.directCustom = directCustom?.map(ListRule.normalizeRuleText)
        next.directSites = directSites?.map { site in
            DirectSite(
                name: ListRule.normalizeRuleText(site.name),
                domains: site.domains.map(ListRule.normalizeRuleText)
            )
        }
        next.directExceptions = directExceptions?.map(ListRule.normalizeRuleText)
        next.proxyRoutes = proxyRoutes?.map { route in
            var route = route
            route.sites = route.sites.map(ListRule.normalizeRuleText)
            route.exceptions = route.exceptions?.map(ListRule.normalizeRuleText)
            return route
        }
        if var tdns = tunnelDNS {
            tdns.rules = tdns.rules.map(ListRule.normalizeRuleText)
            next.tunnelDNS = tdns
        }
        if var egress = egressProtection {
            egress.groups = egress.groups.map { group in
                var group = group
                group.sites = group.sites.map(ListRule.normalizeRuleText)
                group.exceptions = group.exceptions?.map(ListRule.normalizeRuleText)
                group.matches = group.matches?.map(ListRule.normalizeRuleText)
                group.exceptionMatches = group.exceptionMatches?.map(ListRule.normalizeRuleText)
                return group
            }
            next.egressProtection = egress
        }
        return next
    }
}
