import Foundation

// Settings recovery regression tests (DESIGN.md §139, F-29).
// Runs against an isolated UserDefaults suite (rewritten in Models.swift)
// and a temporary backup file passed on the command line.

var failures = 0
func check(_ ok: Bool, _ name: String) {
    print(ok ? "PASS" : "FAIL", name)
    if !ok { failures += 1 }
}

@main
struct SettingsRecoveryTest {
    static func main() {
        let suite = AppGroups.suiteName
        precondition(suite.contains("recoverytest"), "must use isolated test suite")
        let defaults = UserDefaults(suiteName: suite)!
        let backupURL = URL(fileURLWithPath: CommandLine.arguments[1])
        ProfileStore.backupFileURLOverride = backupURL
        defer {
            defaults.removePersistentDomain(forName: suite)
            try? FileManager.default.removeItem(at: backupURL)
        }

        // 1. One unknown DNS fallback enum value in tunnelDNS + startup migration + saveAppSettings.
        defaults.removePersistentDomain(forName: suite)
        try? FileManager.default.removeItem(at: backupURL)
        let futureSettingsJSON = """
        {
          "dropProtection": false,
          "presetsDropped": false,
          "networksMigrated": true,
          "directSites": [{"id": "00000000-0000-0000-0000-000000000001", "name": "DirectSite", "domains": ["direct.example"]}],
          "proxyRoutes": [{"id": "00000000-0000-0000-0000-000000000002", "name": "MyProxy", "kind": "socks5", "host": "127.0.0.1", "port": 1080, "sites": ["proxied.example"], "enabled": true}],
          "tunnelDNS": {
            "dns": {"primary": "198.51.100.53", "doh": false, "fallback": {"target": "futureTarget"}},
            "rules": ["corp.example"]
          }
        }
        """
        let raw = Data(futureSettingsJSON.utf8)
        defaults.set(raw, forKey: AppGroups.appSettingsKey)

        ProfileStore.migrateSplitList()
        _ = ProfileStore.retireCiscoConnection(clientPresent: false)
        ProfileStore.saveAppSettings(AppSettings())

        check(defaults.data(forKey: AppGroups.appSettingsKey) == raw,
              "original unreadable appSettings data is not overwritten by migration or save")
        check(defaults.data(forKey: AppGroups.appSettingsBackupKey) == raw,
              "verbatim backup is saved under appSettingsBackupKey")
        check((try? Data(contentsOf: backupURL)) == raw,
              "verbatim backup file is written to settings-backup.json")
        check(ProfileStore.unreadableSettingsNotice?.contains("已将原始设置原样备份") == true,
              "user-facing notice explains backup and salvage")
        let loaded = ProfileStore.loadAppSettings()
        check(loaded.proxyRoutes?.first?.name == "MyProxy",
              "readable proxyRoutes are preserved when another field cannot decode")
        check(loaded.directSites?.first?.domains == ["direct.example"],
              "readable directSites are preserved when another field cannot decode")
        check(loaded.dropProtection == false,
              "readable scalar settings are preserved when another field cannot decode")
        check(loaded.tunnelDNS?.dns.primary == "198.51.100.53" && loaded.tunnelDNS?.rules == ["corp.example"],
              "tunnelDNS primary and rules are salvaged even when fallback target is unknown")

        // 2. Unknown EgressProtection.Unverified value fails closed to .block while keeping sites and countries.
        defaults.removePersistentDomain(forName: suite)
        try? FileManager.default.removeItem(at: backupURL)
        let futureEgressJSON = """
        {
          "presetsDropped": true,
          "networksMigrated": true,
          "egressProtection": {
            "enabled": true,
            "groups": [{
              "id": 1,
              "name": "StrictRule",
              "enabled": true,
              "sites": ["bank.example"],
              "expect": ["ZZ"],
              "unverified": "futureStrictMode"
            }]
          }
        }
        """
        let rawEgress = Data(futureEgressJSON.utf8)
        defaults.set(rawEgress, forKey: AppGroups.appSettingsKey)
        ProfileStore.migrateSplitList()
        check(defaults.data(forKey: AppGroups.appSettingsKey) == rawEgress,
              "unreadable egressProtection raw data is not overwritten")
        let salvagedEgress = ProfileStore.loadAppSettings().egressProtection
        check(salvagedEgress?.enabled == true
              && salvagedEgress?.groups.first?.sites == ["bank.example"]
              && salvagedEgress?.groups.first?.expect == ["ZZ"]
              && salvagedEgress?.groups.first?.unverified == .block,
              "unknown egress unverified enum salvages fail-closed as .block")

        // 3. Completely corrupt non-JSON bytes are backed up verbatim and never overwritten.
        defaults.removePersistentDomain(forName: suite)
        try? FileManager.default.removeItem(at: backupURL)
        let corrupt = Data("{not-valid-json".utf8)
        defaults.set(corrupt, forKey: AppGroups.appSettingsKey)
        ProfileStore.migrateSplitList()
        ProfileStore.saveAppSettings(AppSettings())
        check(defaults.data(forKey: AppGroups.appSettingsKey) == corrupt,
              "corrupt non-JSON appSettings data is not overwritten")
        check(defaults.data(forKey: AppGroups.appSettingsBackupKey) == corrupt,
              "corrupt non-JSON appSettings data is backed up verbatim")
        check(ProfileStore.unreadableSettingsNotice?.contains("损坏") == true,
              "corrupt non-JSON notice tells the user")

        // 4. Corrupt Profile is backed up verbatim and not overwritten by saveProfile.
        defaults.removePersistentDomain(forName: suite)
        let corruptProfile = Data("{\"defaultMode\":\"futureMode\"}".utf8)
        defaults.set(corruptProfile, forKey: AppGroups.profileKey)
        _ = ProfileStore.loadProfile()
        ProfileStore.saveProfile(Profile())
        check(defaults.data(forKey: AppGroups.profileKey) == corruptProfile,
              "unreadable profile data is not overwritten")
        check(defaults.data(forKey: AppGroups.profileBackupKey) == corruptProfile,
              "unreadable profile data is backed up verbatim")

        // 5. Normal valid settings load cleanly with no notice and save normally.
        defaults.removePersistentDomain(forName: suite)
        var normal = AppSettings()
        normal.dropProtection = false
        normal.presetsDropped = true
        normal.networksMigrated = true
        ProfileStore.saveAppSettings(normal)
        check(ProfileStore.unreadableSettingsNotice == nil, "valid settings produce no warning")
        check(ProfileStore.loadAppSettings().dropProtection == false, "valid settings round-trip")

        if failures > 0 { exit(1) }
    }
}
