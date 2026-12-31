import Foundation

// C-05 Swift persisted-file fault-injection matrix (DESIGN §146.2).
// Exercises all 7 fault modes (corrupt, truncated, empty, legacy, future,
// no-write-permission, power-loss half-write) across App and Helper Swift
// persisted stores: appSettings, profile, rules, dropHistory, settings-backup,
// CookieStore (session.json), and VpncScript (alwaysconnect-vpnc.sh).
// Runs against an isolated UserDefaults suite and scratch temp directory.

var failures = 0
func check(_ ok: Bool, _ name: String) {
    print(ok ? "PASS" : "FAIL", name)
    if !ok { failures += 1 }
}

@main
struct PersistedFilesTest {
    static func main() {
        let suite = AppGroups.suiteName
        precondition(suite.contains("persistedfilestest"), "must use isolated test suite")
        let defaults = UserDefaults(suiteName: suite)!
        let work = URL(fileURLWithPath: CommandLine.arguments[1])
        try? FileManager.default.createDirectory(at: work, withIntermediateDirectories: true)
        let backupURL = work.appendingPathComponent("settings-backup.json")
        let nonRoot = geteuid() != 0
        ProfileStore.backupFileURLOverride = backupURL
        defer {
            defaults.removePersistentDomain(forName: suite)
        }

        // 1. appSettings across 7 fault modes: empty, truncated, corrupt, legacy, future, ro-backup, power-loss tmp.
        let validApp = """
        {"dropProtection":false,"presetsDropped":true,"networksMigrated":true,"directSites":[{"id":"00000000-0000-0000-0000-000000000001","name":"Site","domains":["direct.example"]}]}
        """
        let appFaults: [(String, Data)] = [
            ("empty", Data()),
            ("truncated", Data(validApp.prefix(validApp.count / 2).utf8)),
            ("corrupt", Data([0xff, 0xfe, 0x7b, 0x62, 0x61, 0x64])),
            ("future-unknown-enum", Data("""
            {"dropProtection":true,"presetsDropped":true,"networksMigrated":true,"futureExtra":99,"egressProtection":{"enabled":true,"groups":[{"id":1,"name":"G","enabled":true,"sites":["bank.example"],"expect":["US"],"unverified":"futureStrict"}]}}
            """.utf8)),
        ]
        for (name, raw) in appFaults {
            defaults.removePersistentDomain(forName: suite)
            try? FileManager.default.removeItem(at: backupURL)
            defaults.set(raw, forKey: AppGroups.appSettingsKey)
            ProfileStore.migrateSplitList()
            _ = ProfileStore.retireCiscoConnection(clientPresent: false)
            check(defaults.data(forKey: AppGroups.appSettingsKey) == raw,
                  "appSettings[\(name)]: startup migrations never overwrite unreadable data")
            check(defaults.data(forKey: AppGroups.appSettingsBackupKey) == raw,
                  "appSettings[\(name)]: verbatim backup stored in defaults")
            check((try? Data(contentsOf: backupURL)) == raw,
                  "appSettings[\(name)]: verbatim backup written to settings-backup.json")
            check(ProfileStore.unreadableSettingsNotice != nil,
                  "appSettings[\(name)]: user-facing notice surfaced")
            if name == "future-unknown-enum" {
                let loaded = ProfileStore.loadAppSettings()
                check(loaded.egressProtection?.groups.first?.unverified == .block,
                      "appSettings[future-unknown-enum]: fails closed to .block")
            }
        }

        // Legacy appSettings (missing newer fields) decodes cleanly with zero warning.
        defaults.removePersistentDomain(forName: suite)
        try? FileManager.default.removeItem(at: backupURL)
        defaults.set(Data(#"{"dropProtection":true}"#.utf8), forKey: AppGroups.appSettingsKey)
        let legacyApp = ProfileStore.loadAppSettings()
        check(legacyApp.isDropProtectionOn && ProfileStore.unreadableSettingsNotice == nil,
              "appSettings[legacy]: minimal old JSON loads cleanly without warning")

        // All-field round-trip guard: every stored property of AppSettings must be
        // populated with a non-default value and survive JSON encode -> decode intact;
        // Mirror automatically fails if a future stored property is added without decoding it.
        var full = AppSettings()
        full.notificationAggregation = false
        full.globalHotkeyEnabled = true
        full.hotkeyKeyCode = 9
        full.hotkeyModifiers = 768
        full.hotkeyCharacters = "V"
        full.dropProtection = false
        full.connectionMode = "own"
        full.clientCertificate = "none"
        full.directGroups = ["custom"]
        full.directCustom = ["custom.example"]
        full.directSites = [DirectSite(name: "Work", domains: ["work.example"])]
        full.directExceptions = ["no-direct.example"]
        full.autoLAN = false
        full.networksMigrated = true
        full.presetsDropped = true
        full.approvalCard = false
        full.onDemandEnabled = true
        full.onDemandRules = [OnDemandRule(id: "r1", name: "Office", network: "wifi", ssids: ["OfficeWiFi"], domains: ["corp.example"], servers: ["198.51.100.53"], probe: nil, action: "disconnect")]
        full.egressProtection = EgressProtection(enabled: true, groups: [EgressProtection.Group(id: 1, name: "Bank", enabled: true, sites: ["bank.example"], expect: ["US"])])
        full.tunnelDNS = TunnelDNSSettings(dns: DNSOverride(primary: "198.51.100.53", backup: "198.51.100.54", doh: false, fallback: nil), rules: ["corp.example"])
        full.proxyRoutes = [ProxyRoute(name: "P1", kind: .socks5, host: "127.0.0.1", port: 1080, sites: ["proxy.example"])]
        full.directPaused = true
        full.proxiesPaused = true
        full.egressPausedRules = [1, 2]
        full.siteListsAutoUpdate = false
        full.wizardCompleted = true
        let defaultMirror = Dictionary(uniqueKeysWithValues: Mirror(reflecting: AppSettings()).children.compactMap { child -> (String, String)? in
            guard let label = child.label else { return nil }
            return (label, String(describing: child.value))
        })
        let fullChildren = Array(Mirror(reflecting: full).children)
        check(!fullChildren.isEmpty, "appSettings[roundtrip-coverage]: Mirror enumerated stored properties")
        for child in fullChildren {
            guard let label = child.label else { continue }
            let valDesc = String(describing: child.value)
            let defDesc = defaultMirror[label]
            check(valDesc != defDesc && valDesc != "nil",
                  "appSettings[roundtrip-coverage]: field '\(label)' populated with non-default value")
        }
        let encodedFull = try! JSONEncoder().encode(full)
        let decodedStrict = try? JSONDecoder().decode(AppSettings.self, from: encodedFull)
        let decodedStore = ProfileStore.decodeAppSettings(from: encodedFull)
        check(decodedStrict == full && decodedStore.settings == full && !decodedStore.unreadable,
              "appSettings[roundtrip]: all fields encode and decode identically without loss")

        // Power-loss half-write: dangling tmp beside backup dir does not block backup/save.
        defaults.removePersistentDomain(forName: suite)
        try? FileManager.default.removeItem(at: backupURL)
        let danglingTmp = work.appendingPathComponent(".settings-backup.json.tmp.999")
        try? Data("{half".utf8).write(to: danglingTmp)
        let corruptForTmp = Data("{corrupt".utf8)
        defaults.set(corruptForTmp, forKey: AppGroups.appSettingsKey)
        var fixed = ProfileStore.loadAppSettings()
        fixed.dropProtection = true
        check(ProfileStore.saveAppSettings(fixed),
              "appSettings[powerloss]: dangling tmp does not block backup and save")

        // No write permission on backup directory: saveAppSettings MUST refuse to overwrite original.
        if nonRoot {
            let roDir = work.appendingPathComponent("ro-backup")
            try? FileManager.default.createDirectory(at: roDir, withIntermediateDirectories: true)
            try? FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: roDir.path)
            ProfileStore.backupFileURLOverride = roDir.appendingPathComponent("settings-backup.json")
            defaults.removePersistentDomain(forName: suite)
            let raw = Data("{broken-ro".utf8)
            defaults.set(raw, forKey: AppGroups.appSettingsKey)
            var edit = ProfileStore.loadAppSettings()
            edit.dropProtection = false
            check(!ProfileStore.saveAppSettings(edit),
                  "appSettings[no-write-permission]: refuses to overwrite when backup cannot write")
            check(defaults.data(forKey: AppGroups.appSettingsKey) == raw,
                  "appSettings[no-write-permission]: original raw data preserved")
            try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: roDir.path)
            ProfileStore.backupFileURLOverride = backupURL
        }

        // 2. profile, rules, dropHistory across empty / truncated / corrupt / legacy / future.
        for (name, raw) in [("empty", Data()), ("truncated", Data("{\"server\":\"vpn".utf8)), ("corrupt", Data("!!!".utf8))] {
            defaults.removePersistentDomain(forName: suite)
            defaults.set(raw, forKey: AppGroups.profileKey)
            defaults.set(raw, forKey: AppGroups.rulesKey)
            defaults.set(raw, forKey: AppGroups.dropHistoryKey)
            let p = ProfileStore.loadProfile()
            let r = ProfileStore.loadRules()
            let d = ProfileStore.loadDropHistory()
            check(p.server.isEmpty && r.isEmpty && d.isEmpty,
                  "profile/rules/dropHistory[\(name)]: unreadable payloads never crash and return safe empty defaults")
        }
        defaults.removePersistentDomain(forName: suite)
        defaults.set(Data(#"{"server":"vpn.example","futureKey":"ignored"}"#.utf8), forKey: AppGroups.profileKey)
        check(ProfileStore.loadProfile().server == "vpn.example",
              "profile[legacy+future]: missing old fields default safely and unknown future keys are ignored")

        // 3. CookieStore (session.json) across all 7 faults.
        let cookieBase = work.appendingPathComponent("cookies")
        try? FileManager.default.createDirectory(at: cookieBase, withIntermediateDirectories: true)
        let goodCookie = #"{"cookie":"tok123","gateway":"https://vpn.example","serverFingerprint":"","savedAtUnix":1700000000}"#
        let cookieCases: [(String, Data?)] = [
            ("corrupt", Data("not-json".utf8)),
            ("truncated", Data(goodCookie.prefix(20).utf8)),
            ("empty", Data()),
            ("legacy", Data(#"{"cookie":"old","gateway":"https://vpn.example"}"#.utf8)),
            ("future", Data(#"{"cookie":"fut99","gateway":"https://vpn.example","serverFingerprint":"","savedAtUnix":1700000000,"v":2}"#.utf8)),
            ("powerloss", Data(goodCookie.utf8)),
        ]
        for (name, payload) in cookieCases {
            let dir = cookieBase.appendingPathComponent(name)
            try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            let file = dir.appendingPathComponent("session.json")
            if let payload { try? payload.write(to: file) }
            if name == "powerloss" {
                try? Data("{half".utf8).write(to: dir.appendingPathComponent("session.json.tmp"))
            }
            let store = CookieStore(fileURL: file)
            let loaded = store.usableRecord(for: "https://vpn.example")
            if name == "future" {
                check(loaded?.cookie == "fut99", "CookieStore[future]: decodes future fields and reuses cookie")
            } else if name == "powerloss" {
                check(loaded?.cookie == "tok123", "CookieStore[powerloss]: dangling .tmp leaves valid session.json intact")
            } else {
                check(loaded == nil, "CookieStore[\(name)]: unreadable/incomplete cookie safely returns nil")
                // Auto-rebuilds on next save.
                store.save(cookie: "rebuilt-\(name)", gateway: "https://vpn.example")
                check(store.usableRecord(for: "https://vpn.example")?.cookie == "rebuilt-\(name)",
                      "CookieStore[\(name)]: rebuilds cleanly on next save")
            }
        }
        if nonRoot {
            let roDir = cookieBase.appendingPathComponent("ro")
            try? FileManager.default.createDirectory(at: roDir, withIntermediateDirectories: true)
            try? FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: roDir.path)
            let store = CookieStore(fileURL: roDir.appendingPathComponent("session.json"))
            store.save(cookie: "x", gateway: "https://vpn.example")
            check(store.usableRecord(for: "https://vpn.example") == nil,
                  "CookieStore[no-write-permission]: write failure never crashes")
            try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: roDir.path)
        }

        // 4. VpncScript (alwaysconnect-vpnc.sh): corrupt / empty / truncated / wide-perms rebuilt; read-only handled.
        let vpncDir = work.appendingPathComponent("vpnc")
        try? FileManager.default.createDirectory(at: vpncDir, withIntermediateDirectories: true)
        try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: vpncDir.path)
        let vpncFile = vpncDir.appendingPathComponent("alwaysconnect-vpnc.sh")
        for (name, bytes, perms) in [
            ("empty", Data(), 0o700),
            ("corrupt", Data("#!/bin/sh\necho tampered\n".utf8), 0o700),
            ("truncated", Data("#!/bin".utf8), 0o700),
            ("wide-perms", Data(VpncScript.text.utf8), 0o644),
        ] {
            try? bytes.write(to: vpncFile)
            try? FileManager.default.setAttributes([.posixPermissions: perms], ofItemAtPath: vpncFile.path)
            let installed = try? VpncScript.install(to: vpncDir)
            let attrs = try? FileManager.default.attributesOfItem(atPath: vpncFile.path)
            let mode = (attrs?[.posixPermissions] as? NSNumber)?.intValue ?? 0
            let text = try? String(contentsOf: vpncFile, encoding: .utf8)
            check(installed == vpncFile.path && text == VpncScript.text && (mode & 0o777) == 0o700,
                  "VpncScript[\(name)]: automatically rebuilt with 0700 and exact script")
        }
        if nonRoot {
            let roVpnc = work.appendingPathComponent("vpnc-ro")
            try? FileManager.default.createDirectory(at: roVpnc, withIntermediateDirectories: true)
            try? FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: roVpnc.path)
            var threw = false
            do { _ = try VpncScript.install(to: roVpnc) } catch { threw = true }
            check(threw, "VpncScript[no-write-permission]: reports error cleanly when unwritable")
            try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: roVpnc.path)
        }

        if failures > 0 { exit(1) }
    }
}
