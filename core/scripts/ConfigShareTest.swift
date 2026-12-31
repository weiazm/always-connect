// Configuration sharing end to end (DESIGN.md §七十五): the App's own
// export, import, write and undo code (Sources/App/ConfigShare.swift) with
// the Rust core, in a settings suite of its own and an in-memory keychain.
// The background service is a stand-in that records what it was told.
// Built and run by scripts/config-share-test.sh; sample data only.
import Foundation

// MARK: - Stand-ins for the App pieces that talk to the service

final class HelperClient {
    var loginSettingsSaves = 0
    func loginSettingsSaved() { loginSettingsSaves += 1 }
    enum State { case disconnected, connected }
    static let shared = HelperClient()
    var state = State.disconnected
    var proxyOnlyRunning = false
    var refuseEgress = false
    var holdRules = false
    var pendingRules: ((Bool?) -> Void)?
    var calls: [String] = []

    func pushDirectDomains(completion: ((Bool?) -> Void)? = nil) {
        calls.append("pushDirectDomains")
        if holdRules { pendingRules = completion } else { completion?(true) }
    }
    func dropProtectionChanged() { calls.append("dropProtectionChanged") }
    func updateAllowNetworks(_ networks: [String], completion: @escaping (Bool?) -> Void) {
        calls.append("updateAllowNetworks")
        completion(true)
    }
    /// As the real one: refused while a save is not allowed, otherwise stored.
    func saveEgress(_ config: EgressProtection, replacing previous: EgressProtection? = nil,
                    completion: @escaping (Bool) -> Void) {
        calls.append("saveEgress")
        let stored = ProfileStore.loadAppSettings().egressProtection ?? EgressProtection()
        guard !refuseEgress, previous == nil || previous == stored else { completion(false); return }
        var settings = ProfileStore.loadAppSettings()
        settings.egressProtection = config
        ProfileStore.saveAppSettings(settings, updatingEgress: true)
        completion(true)
    }
}

enum DirectList {
    static func pushNetworks() { HelperClient.shared.calls.append("pushNetworks") }
}

enum HelperInstaller {
    static var installedHelperMatchesBundle = true
}

final class ApprovalPrompt {
    static let shared = ApprovalPrompt()
    func settingsChanged() { HelperClient.shared.calls.append("approvalChanged") }
}

@main
struct ConfigShareTest {
    static var fails = 0
    static func check(_ name: String, _ ok: Bool) {
        print("\(ok ? "PASS" : "FAIL") \(name)")
        if !ok { fails += 1 }
    }

    static var vault: [String: String] = [:]

    static func wipe() {
        UserDefaults(suiteName: AppGroups.suiteName)!.removePersistentDomain(forName: AppGroups.suiteName)
    }

    /// Runs the asynchronous import (or undo) to its end.
    static func wait<T>(_ start: (@escaping (T) -> Void) -> Void) -> T {
        var result: T?
        start { result = $0 }
        while result == nil { RunLoop.main.run(until: Date().addingTimeInterval(0.01)) }
        return result!
    }

    static func main() {
        precondition(AppGroups.suiteName.hasPrefix("/"), "the test must not use the App's own settings")
        let legacyDNS = try? JSONDecoder().decode(DNSOverride.self, from: Data(#"{"primary":"203.0.113.53","companyFallback":true}"#.utf8))
        check("the old fallback preference selects tunnel DNS", legacyDNS?.fallback?.target == .tunnel)
        let legacyTunnel = try? JSONDecoder().decode(TunnelDNSSettings.self,
            from: Data(#"{"dns":{"primary":"203.0.113.53"},"companyDomains":[".Old.Example.","Internal"]}"#.utf8))
        check("the old settings keep their suffix meaning and re-encode as rules",
              legacyTunnel?.rules == ["old.example", "domain:internal"]
              && legacyTunnel?.wire?.contains("\"rules\"") == true
              && legacyTunnel?.wire?.contains("companyDomains") == false)
        SecretVault.load = { vaultReadCount += 1; return vault.isEmpty ? .missing : .found(vault) }
        SecretVault.save = { all, _ in vault = all; return true }
        SecretVault.names = { Array(vault.keys) }
        SecretVault.readLegacy = { _, _ in nil }
        SecretVault.hasLegacy = { _, _ in false }

        // MARK: The sharer
        wipe()
        var profile = Profile()
        profile.servers = [ServerEntry(name: "VPN-A", address: "vpn-a.example.com", ciscoName: "VPN-A"),
                           ServerEntry(name: "VPN-B", address: "vpn-b.example.com")]
        profile.server = "VPN-A"
        profile.group = "Staff"
        ProfileStore.saveProfile(profile)
        var socks = ProxyRoute(name: "示例 SOCKS5", kind: .socks5, host: "198.51.100.9", port: 1080,
                               sites: ["full:api.example.net", "geosite:github"], username: "alice")
        socks.dns = DNSOverride(primary: "203.0.113.53", backup: nil, doh: false,
                                fallback: .init(target: .custom, server: "203.0.113.54"))
        socks.passwordStamp = ProxyPasswords.save("p@ss word", for: socks) ? "s1" : nil
        var hy = ProxyRoute(name: "示例 Hysteria2", kind: .hysteria2, host: "proxy.example.net", port: 443,
                            sites: ["198.51.100.0/24"], hysteriaPorts: "443,20000-30000", sni: "proxy.example.net",
                            obfs: "salamander", upMbps: 50, downMbps: 200, hopSeconds: 30)
        hy.exceptions = ["full:static.example.org"]
        hy.passwordStamp = ProxyPasswords.save("s3cret/+", for: hy) ? "s2" : nil
        hy.obfsPasswordStamp = ProxyPasswords.saveObfs("ob fs", for: hy) ? "s3" : nil
        var settings = AppSettings()
        settings.directSites = [DirectSite(name: "example.com", domains: ["example.com"]),
                                DirectSite(name: "203.0.113.0/24", domains: ["203.0.113.0/24"])]
        settings.directExceptions = ["full:login.example.com"]
        settings.proxyRoutes = [socks, hy]
        let tunnel = TunnelDNSSettings(
            dns: DNSOverride(primary: "https://dns.example.com/dns-query", backup: nil, doh: true, fallback: nil),
            rules: ["internal.example", "domain:intranet", "full:help.example.net", "geosite:github"])
        settings.tunnelDNS = tunnel
        ProfileStore.saveAppSettings(settings)
        var egress = EgressProtection()
        egress.enabled = true
        egress.groups = [EgressProtection.Group(id: 3, name: "示例：只从美国出口", enabled: true, sites: ["shop.example.com"],
                                                exceptions: ["full:cdn.shop.example.com"], expect: ["US"], unverified: .whenWrong)]
        egress.groups[0].dns = DNSOverride(primary: "192.0.2.53", backup: nil, doh: false, fallback: nil)
        settings = ProfileStore.loadAppSettings()
        settings.egressProtection = egress
        ProfileStore.saveAppSettings(settings, updatingEgress: true)
        check("the sharer's passwords are in the stand-in keychain", vault.count == 3)

        let local = ConfigShare.local()
        func request(_ l: ConfigShare.Local, full: Bool, tunnelDNS: Bool = true) -> ConfigShare.ExportRequest {
            ConfigShare.ExportRequest(local: l, direct: true, proxies: l.proxies.map(\.id), egress: l.egress.map(\.id),
                                      cisco: true, general: true, tunnel_dns: tunnelDNS,
                                      full_links: full, app_version: "0.6.0", date: "2026-11-28")
        }
        let vaultReadsBefore = vaultReads
        guard let hidden = ConfigShare.export(request(local, full: false)) else { check("export answers", false); exit(1) }
        check("export includes the custom tunnel DNS only when selected",
              hidden.text.contains("[tunnel_dns]") && hidden.text.contains("format = 2")
              && hidden.text.contains("\"full:help.example.net\"") && !hidden.text.contains("company_domains")
              && ConfigShare.export(request(local, full: false, tunnelDNS: false))?.text.contains("[tunnel_dns]") == false)
        check("export without full links reads no keychain", vaultReads == vaultReadsBefore)
        let liveTunnelRule = ProfileStore.loadAppSettings().directRuleText.split(separator: "\n")
            .first { $0.hasPrefix("tunneldns:") }
        check("the App sends both the original rules and a verified site-list expansion to the service",
              liveTunnelRule?.contains("domain:intranet") == true
              && liveTunnelRule?.contains("expandedSites") == true
              && liveTunnelRule?.contains("github.com") == true)
        check("hidden export has no address, account or password",
              !["198.51.100.9", "alice", "p@ss", "s3cret", "ob fs", "\"proxy.example.net"].contains { hidden.text.contains($0) })
        check("hidden export keeps every rule and exception",
              ["example.com", "203.0.113.0/24", "full:login.example.com", "full:api.example.net", "geosite:github",
               "198.51.100.0/24", "full:static.example.org", "shop.example.com", "full:cdn.shop.example.com"]
                .allSatisfy { hidden.text.contains("\"\($0)\"") })
        check("hidden export has placeholders and says so", hidden.to_fill == 2 && !hidden.contains_secrets
              && hidden.text.contains("{host}") && hidden.text.contains("contains_secrets = false"))
        check("Cisco servers and group are exported as they are",
              hidden.text.contains("vpn-a.example.com") && hidden.text.contains("group = \"Staff\""))

        let full = ConfigShare.export(request(ConfigShare.local(secrets: true), full: true))!
        check("full export carries the links and says so", full.contains_secrets
              && full.text.contains("socks5://alice:p%40ss%20word@198.51.100.9:1080")
              && full.text.contains("hysteria2://s3cret%2F%2B@proxy.example.net:443,20000-30000/")
              && full.text.contains("obfs-password=ob%20fs") && full.text.contains("本文件含代理的完整链接"))
        if case .link(let l) = ProxyLink.parse("socks5://alice:p%40ss%20word@198.51.100.9:1080") {
            check("the exported SOCKS5 link reads back in the proxy editor", l.username == "alice" && l.password == "p@ss word")
        } else { check("the exported SOCKS5 link reads back in the proxy editor", false) }
        let fullHy = full.text.split(separator: "\n").first { $0.contains("hysteria2://") }
            .map { String($0.dropFirst("link = \"".count).dropLast()) } ?? ""
        if case .link(let l) = ProxyLink.parse(fullHy) {
            check("the exported Hysteria2 link reads back in the proxy editor",
                  l.password == "s3cret/+" && l.obfsPassword == "ob fs" && l.ports == "443,20000-30000" && l.sni == "proxy.example.net")
        } else { check("the exported Hysteria2 link reads back in the proxy editor", false) }

        // MARK: The recipient: some rules of their own, a proxy with the same name, protection off
        wipe()
        vault = [:]
        var mine = Profile()
        mine.servers = [ServerEntry(name: "VPN-A", address: "vpn-a.example.com", ciscoName: "VPN-A")]
        mine.server = "VPN-A"
        ProfileStore.saveProfile(mine)
        var own = AppSettings()
        own.directSites = [DirectSite(name: "example.com", domains: ["example.com"]),
                           DirectSite(name: "own.example.org", domains: ["own.example.org"])]
        own.proxyRoutes = [ProxyRoute(name: "示例 SOCKS5", kind: .http, host: "198.51.100.77", port: 8080, sites: ["own.example.net"])]
        own.autoLAN = false
        ProfileStore.saveAppSettings(own)
        let ownEgress = EgressProtection()
        let beforeSettings = ProfileStore.loadAppSettings()
        let beforeProfile = ProfileStore.loadProfile()

        guard let preview = ConfigShare.preview(hidden.text), preview.ok else { check("preview reads the file", false); exit(1) }
        check("preview: rules this Mac has are marked", preview.direct?.rules.first { $0.text == "example.com" }?.new == false
              && preview.direct?.added_rules == 1 && preview.direct?.added_exceptions == 1)
        check("preview: the same-named proxy is renamed", preview.proxies.first?.import_name == "示例 SOCKS5（导入）")
        check("preview: the link box hint is in words", preview.proxies.first?.hint == "socks5://用户名:密码@地址:1080")
        check("preview: only differing switches are offered", preview.general.map(\.key) == ["auto_lan"])
        check("preview: the tunnel, proxy and exit protection each show their selected DNS",
              preview.tunnel_dns?.dns.contains("dns.example.com") == true && preview.tunnel_dns?.rules.count == 4
              && preview.tunnel_dns?.replaces == false && preview.tunnel_dns?.same == false
              && preview.proxies.first?.dns?.contains("203.0.113.53") == true
              && preview.egress.first?.dns?.contains("192.0.2.53") == true)
        check("preview: a link with placeholders is refused",
              ConfigShare.parseLink("socks5://{host}:1080")?.problem != nil && ConfigShare.parseLink("  ") == nil)

        var choices = ConfigShare.Choices(direct: true, proxies: true, egress: true, cisco: true, general: true,
                                          tunnelDNS: preview.tunnel_dns?.shouldImport() ?? false)
        choices.links = [0: "  socks5://bob:pw@198.51.100.30:1080\n", 1: ""]
        HelperClient.shared.calls = []
        let invalid = wait { done in ConfigShare.importNow(hidden.text + "\n[", choices: choices, completion: done) }
        check("CFG-12: a malformed document changes none of the selected sections",
              invalid.undo == nil && ProfileStore.loadAppSettings() == beforeSettings
              && ProfileStore.loadProfile() == beforeProfile && HelperClient.shared.calls.isEmpty)
        let outcome = wait { done in ConfigShare.importNow(hidden.text, choices: choices, completion: done) }
        let after = ProfileStore.loadAppSettings()
        let afterProfile = ProfileStore.loadProfile()
        check("import keeps every rule this Mac had, then adds", (after.directSites ?? []).prefix(2).map(\.name) == ["example.com", "own.example.org"]
              && (after.directSites ?? []).map(\.name).contains("203.0.113.0/24") && after.directExceptions == ["full:login.example.com"])
        let routes = after.proxyRoutes ?? []
        check("import keeps this Mac's proxy first and untouched", routes.first == own.proxyRoutes?.first)
        let linked = routes.first { $0.name == "示例 SOCKS5（导入）" }
        check("a pasted link makes a working proxy with its rules", linked?.enabled == true && linked?.host == "198.51.100.30"
              && linked?.username == "bob" && linked?.sites == ["full:api.example.net", "geosite:github"])
        check("import keeps the selected DNS fallback target", linked?.dns == socks.dns)
        check("its password went to the keychain, not the settings", linked.map { vault["proxy@\($0.keychainServer)"] } == "pw"
              && !String(decoding: try! JSONEncoder().encode(after), as: UTF8.self).contains("\"pw\""))
        let empty = routes.first { $0.name == "示例 Hysteria2" }
        check("a proxy left empty stays off with its rules", empty?.enabled == false && empty?.host == ""
              && empty?.kind == .hysteria2 && empty?.exceptions == ["full:static.example.org"])
        check("an empty proxy shows that its link is missing", empty?.rowSubtitle.contains("还没填链接") == true)
        let groups = after.egressProtection?.groups ?? []
        check("exit protection is added switched off", groups.count == 1 && groups[0].enabled == false
              && groups[0].sites == ["shop.example.com"] && groups[0].expect == ["US"])
        check("Cisco: the missing server is added, the selection kept, the group filled",
              afterProfile.servers.map(\.name) == ["VPN-A", "VPN-B"] && afterProfile.server == "VPN-A" && afterProfile.group == "Staff"
              && afterProfile.servers[0].id == mine.servers[0].id)
        check("the ticked switch changed", after.autoLAN == true)
        check("import sets the tunnel DNS and reports it", after.tunnelDNS == tunnel && outcome.line.contains("Cisco 的 DNS"))
        let calls = HelperClient.shared.calls
        check("CFG-12: a single import notifies the service about the proxy, DNS and exit protection",
              calls.contains("pushNetworks") && calls.filter { $0 == "pushDirectDomains" }.count == 1
              && calls.filter { $0 == "saveEgress" }.count == 1 && !calls.contains("dropProtectionChanged"))
        check("the result line counts what was added", outcome.line.contains("已导入") && outcome.line.contains("1 条直连规则")
              && outcome.line.contains("2 个代理（1 个待填链接）") && outcome.line.contains("1 条出口保护（已暂停）"))

        // Importing the same file again adds no rules.
        let again = wait { done in
            ConfigShare.importNow(hidden.text, choices: ConfigShare.Choices(direct: true, proxies: false, egress: false, cisco: true),
                                  completion: done)
        }
        check("a second import adds no rule or server", ProfileStore.loadAppSettings().directSites == after.directSites
              && ProfileStore.loadProfile().servers == afterProfile.servers && again.line.contains("没有可以加的"))

        // MARK: Undo
        let client = HelperClient.shared
        client.state = .connected
        client.holdRules = true
        client.calls = []
        var undoResult: Bool?
        ConfigShare.undo(outcome.undo!) { undoResult = $0 }
        check("live undo sends restored rules before changing exit protection",
              client.calls.last == "pushDirectDomains" && !client.calls.contains("saveEgress") && undoResult == nil)
        client.pendingRules?(nil)
        check("a live rules timeout does not finish undo or remove exit protection",
              undoResult == false && !client.calls.contains("saveEgress"))
        client.pendingRules = nil
        client.holdRules = false
        let undone = wait { done in ConfigShare.undo(outcome.undo!, completion: done) }
        client.state = .disconnected
        let back = ProfileStore.loadAppSettings()
        check("undo puts the settings back", undone && back.directSites == beforeSettings.directSites
              && back.directExceptions == beforeSettings.directExceptions && back.proxyRoutes == beforeSettings.proxyRoutes
              && back.autoLAN == false && (back.egressProtection ?? EgressProtection()) == ownEgress)
        check("undo puts the Cisco servers back", ProfileStore.loadProfile() == beforeProfile)
        check("undo puts the tunnel DNS back", back.tunnelDNS == beforeSettings.tunnelDNS)
        check("undo removes the passwords it wrote", vault.isEmpty)

        var alternate = ProfileStore.loadAppSettings()
        alternate.tunnelDNS = TunnelDNSSettings(dns: socks.dns!, rules: ["lab.example", "full:help.example.net"])
        ProfileStore.saveAppSettings(alternate)
        let differs = ConfigShare.preview(hidden.text)?.tunnel_dns
        check("preview distinguishes a DNS replacement and already installed rules",
              differs?.replaces == true && differs?.local?.contains("203.0.113.53") == true
              && differs?.rules.first { $0.text == "full:help.example.net" }?.new == false)
        var tunnelOnly = ConfigShare.Choices(direct: false, proxies: false, egress: false, cisco: false)
        tunnelOnly.tunnelDNS = differs?.shouldImport() ?? false
        _ = wait { done in ConfigShare.importNow(hidden.text, choices: tunnelOnly, completion: done) }
        check("leaving the replacement unchecked keeps the original DNS and rules",
              ProfileStore.loadAppSettings().tunnelDNS == alternate.tunnelDNS)

        tunnelOnly.tunnelDNS = differs?.shouldImport(allowReplacement: true) ?? false
        HelperInstaller.installedHelperMatchesBundle = false
        let outdated = wait { done in ConfigShare.importNow(hidden.text, choices: tunnelOnly, completion: done) }
        check("a mismatched service is explained without touching DNS settings",
              outdated.line.contains("更新后台服务") && ProfileStore.loadAppSettings().tunnelDNS == alternate.tunnelDNS)
        HelperInstaller.installedHelperMatchesBundle = true
        HelperClient.shared.calls = []
        _ = wait { done in ConfigShare.importNow(hidden.text, choices: tunnelOnly, completion: done) }
        check("a selected replacement merges rules and sends the updated configuration",
              ProfileStore.loadAppSettings().tunnelDNS?.dns == tunnel.dns
              && ProfileStore.loadAppSettings().tunnelDNS?.rules == ["lab.example", "full:help.example.net",
                                                                   "internal.example", "domain:intranet", "geosite:github"]
              && HelperClient.shared.calls.contains("pushDirectDomains"))

        // MARK: The service refuses the exit protection save
        HelperClient.shared.refuseEgress = true
        let refused = wait { done in ConfigShare.importNow(hidden.text, choices: choices, completion: done) }
        check("a refused exit protection is reported, the rest imported",
              refused.line.contains("出口保护没有导入") && (ProfileStore.loadAppSettings().proxyRoutes ?? []).count == 3
              && (ProfileStore.loadAppSettings().egressProtection?.groups ?? []).isEmpty)
        HelperClient.shared.refuseEgress = false

        // MARK: Turning drop protection off with the switches also turns exit protection off
        wipe()
        var guarded = AppSettings()
        guarded.dropProtection = true
        ProfileStore.saveAppSettings(guarded)
        var on = EgressProtection()
        on.enabled = true
        guarded = ProfileStore.loadAppSettings()
        guarded.egressProtection = on
        ProfileStore.saveAppSettings(guarded, updatingEgress: true)
        let offFile = hidden.text.replacingOccurrences(of: "drop_protection = true", with: "drop_protection = false")
        HelperClient.shared.calls = []
        _ = wait { done in
            ConfigShare.importNow(offFile, choices: ConfigShare.Choices(direct: false, proxies: false, egress: false, cisco: false,
                                                                        general: true), completion: done)
        }
        let dropped = ProfileStore.loadAppSettings()
        check("drop protection off also turns exit protection off, and the service is told",
              dropped.dropProtection == false && dropped.egressProtection?.enabled == false
              && HelperClient.shared.calls.contains("dropProtectionChanged"))

        // MARK: VMess missing wsPathStamp secret fails closed on full-link export (never emits path="/")
        wipe()
        vault = [:]
        ProxyPasswords.clearCache()
        let vmMissing = ProxyRoute(name: "VM密路径", kind: .vmess, host: "proxy.example.net", port: 2053,
                                   sites: ["vmess.example"], sni: "ws.example.net", uuidStamp: "u1",
                                   vmessSecurity: "auto", wsHost: "ws.example.net", wsPath: nil,
                                   wsPathStamp: "wp-missing", vmessTLS: true)
        vault["proxy-uuid@proxy-\(vmMissing.id.uuidString)"] = "33333333-4444-5555-6666-777777777777"
        // Intentionally omit proxy-wspath from vault to simulate unreadable/missing Keychain secret.
        var vmSettings = AppSettings()
        vmSettings.proxyRoutes = [vmMissing]
        ProfileStore.saveAppSettings(vmSettings)
        let vmFullExport = ConfigShare.export(ConfigShare.ExportRequest(
            local: ConfigShare.local(secrets: true), direct: false, proxies: [vmMissing.id.uuidString],
            egress: [], cisco: false, general: false, tunnel_dns: false, full_links: true,
            app_version: "0.7.22", date: "2026-12-19"))!
        check("vmess missing wsPathStamp secret falls back to {ws_path} placeholder instead of exporting /",
              vmFullExport.to_fill == 1 && !vmFullExport.contains_secrets
              && vmFullExport.text.contains("path={ws_path}")
              && !vmFullExport.text.contains("33333333-4444"))

        // MARK: In-memory vault write failure during ConfigShare.importNow rolls back atomically
        wipe()
        vault = ["existing@account": "keep-me"]
        let beforeFailSettings = ProfileStore.loadAppSettings()
        let beforeFailProfile = ProfileStore.loadProfile()
        let shareWithTuicAndVmess = """
        [file]
        kind = "alwaysconnect-share"
        format = 2

        [[proxy]]
        name = "导入 TUIC"
        link = "tuic://{uuid}:{password}@{host}:8443?sni={sni}&congestion_control=bbr&alpn=h3"
        rules = ["tuic.example"]

        [[proxy]]
        name = "导入 VMess"
        link = "vmess://{uuid}@{host}:2053?net=ws&scy=auto&path={ws_path}&tls=1&sni={sni}"
        rules = ["vmess.example"]
        """
        let vmImportJson = #"{"v":"2","ps":"VM","add":"proxy.example.net","port":"2053","id":"33333333-4444-5555-6666-777777777777","aid":"0","scy":"auto","net":"ws","type":"none","host":"ws.example.net","path":"/ws?token=tok1","tls":"tls","sni":"ws.example.net"}"#
        let vmImportLink = "vmess://" + Data(vmImportJson.utf8).base64EncodedString()
        let tuicImportLink = "tuic://22222222-3333-4444-5555-666666666666:tuicpw@proxy.example.net:8443?sni=tuic.example.net&congestion_control=bbr&alpn=h3"
        var importChoices = ConfigShare.Choices(direct: false, proxies: true, egress: false, cisco: false)
        importChoices.links = [0: tuicImportLink, 1: vmImportLink]
        SecretVault.save = { _, _ in false }
        let failedImport = wait { done in ConfigShare.importNow(shareWithTuicAndVmess, choices: importChoices, completion: done) }
        check("ConfigShare import vault write failure leaves vault and settings untouched",
              failedImport.undo == nil && failedImport.line.contains("没有导入")
              && vault == ["existing@account": "keep-me"]
              && ProfileStore.loadAppSettings() == beforeFailSettings
              && ProfileStore.loadProfile() == beforeFailProfile)
        SecretVault.save = { all, _ in vault = all; return true }

        // MARK: The old exit protection backup
        let backup = String(decoding: try! JSONEncoder().encode(egress), as: UTF8.self)
        let old = ConfigShare.preview(backup)
        check("the old exit protection backup is read", old?.ok == true && old?.legacy_egress == true && old?.egress.count == 1)

        // MARK: Settings from the retired connection method (§124, OWN-11)
        func launch(_ mode: String?, sites: Bool, username: String, client: Bool) -> (told: Bool, note: Bool, settings: AppSettings) {
            wipe()
            UserDefaults.standard.removeObject(forKey: ProfileStore.connectionMovedNoteKey)
            var saved = AppSettings()
            saved.connectionMode = mode
            saved.directSites = sites ? [DirectSite(name: "example.net", domains: ["example.net"])] : []
            ProfileStore.saveAppSettings(saved)
            if !username.isEmpty { ProfileStore.saveUsername(username) }
            let told = ProfileStore.retireCiscoConnection(clientPresent: client)
            return (told, UserDefaults.standard.bool(forKey: ProfileStore.connectionMovedNoteKey), ProfileStore.loadAppSettings())
        }
        for mode in [nil, "cisco"] as [String?] {
            let name = mode ?? "unset"
            let moved = launch(mode, sites: true, username: "alice", client: true)
            check("\(name): settings move to the own connection and say so once",
                  moved.told && moved.note && moved.settings.connectionMode == "own"
                  && !ProfileStore.retireCiscoConnection(clientPresent: true))
            check("\(name): a direct list that never applied stays paused and complete",
                  moved.settings.directPaused == true && moved.settings.directSites?.count == 1)
            check("\(name): no direct list, nothing to pause",
                  launch(mode, sites: false, username: "alice", client: true).settings.directPaused == nil)
            let fresh = launch(mode, sites: false, username: "", client: true)
            check("\(name): nobody who never logged in is told", !fresh.told && !fresh.note && fresh.settings.connectionMode == "own")
            let proxyOnly = launch(mode, sites: true, username: "alice", client: false)
            check("\(name): nobody without Cisco Secure Client is told", !proxyOnly.told && !proxyOnly.note && proxyOnly.settings.connectionMode == "own")
        }
        let already = launch("own", sites: true, username: "alice", client: true)
        check("own: nothing changes, the direct list keeps running", !already.told && !already.note && already.settings.directPaused == nil)
        UserDefaults.standard.removeObject(forKey: ProfileStore.connectionMovedNoteKey)
        // Cisco Secure Client is not needed any more: with it uninstalled, an
        // entry imported from it still has to connect.
        ProfileStore.saveServers([ServerEntry(name: "Office", address: "gone.example.com", ciscoName: "VPN-Uninstalled")],
                                 selected: "VPN-Uninstalled")
        check("an imported server keeps its address without Cisco Secure Client",
              CiscoProfiles.resolve("VPN-Uninstalled") == "gone.example.com"
              && CiscoProfiles.resolve("VPN-Unknown") == "VPN-Unknown"
              && CiscoProfiles.resolve("vpn.example.com") == "vpn.example.com")

        // Share import normalizes NFD combining-diacritic domains to NFC before Rust core validation,
        // and rejects uncomposable combining marks with a clear Chinese reason.
        wipe()
        let nfdTOML = """
        [file]
        kind = "alwaysconnect-share"
        format = 2
        [split.direct]
        rules = ["mu\u{0308}nchen.de", "z\u{0308}.example"]
        exceptions = ["full:e\u{0301}cole.fr"]
        [tunnel_dns]
        rules = ["man\u{0303}ana.com"]
        [tunnel_dns.dns]
        primary = "1.1.1.1"
        doh = false
        """
        let nfdPreview = ConfigShare.preview(nfdTOML)
        check("share preview normalizes NFD domains to NFC UTF-8 and skips uncomposable combining mark",
              nfdPreview?.ok == true
              && (nfdPreview?.direct?.rules.contains { Array($0.text.utf8) == Array("m\u{00FC}nchen.de".utf8) } == true)
              && (nfdPreview?.direct?.exceptions.contains { Array($0.text.utf8) == Array("full:\u{00E9}cole.fr".utf8) } == true)
              && (nfdPreview?.tunnel_dns?.rules.contains { Array($0.text.utf8) == Array("ma\u{00F1}ana.com".utf8) } == true)
              && (nfdPreview?.skipped.contains { $0.contains("组合音标") } == true))
        var nfdImported: ConfigShare.Outcome?
        let nfdChoices = ConfigShare.Choices(direct: true, proxies: false, egress: false, cisco: false, general: false, tunnelDNS: true)
        ConfigShare.importNow(nfdTOML, choices: nfdChoices) { nfdImported = $0 }
        let afterNFD = ProfileStore.loadAppSettings()
        check("share import stores NFC UTF-8 bytes in settings",
              nfdImported?.undo != nil
              && (afterNFD.directSites?.flatMap(\.domains).contains { Array($0.utf8) == Array("m\u{00FC}nchen.de".utf8) } == true)
              && (afterNFD.directExceptions?.contains { Array($0.utf8) == Array("full:\u{00E9}cole.fr".utf8) } == true)
              && (afterNFD.tunnelDNS?.rules.contains { Array($0.utf8) == Array("ma\u{00F1}ana.com".utf8) } == true))

        wipe()
        print(fails == 0 ? "config-share: all passed" : "config-share: \(fails) failed")
        exit(fails == 0 ? 0 : 1)
    }

    static var vaultReads: Int { vaultReadCount }
}

/// Counts keychain reads through the stand-in (set up in main).
var vaultReadCount = 0
